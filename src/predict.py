"""TAR06 (P2/P3) - Ligação entre o modelo e a aplicação.

Contrato: predict(url: str) -> {"label": "phishing" | "legitimo", "prob": float,
                                "razoes": list[str], "razoes_legitimo": list[str],
                                "origem": "modelo" | "lista_confianca"}
"prob" é a probabilidade estimada de o URL ser phishing (0 a 1).
"origem" diz quem decidiu: o modelo ou a lista de domínios de confiança (dominios_confianca.py).
predict(url, usar_lista=False) desliga a lista; serve só para avaliar o modelo sozinho (TAR11).
"razoes" são os sinais de risco; "razoes_legitimo" são os sinais a favor de legítimo (TAR15).
Quando o resultado é phishing, "razoes_legitimo" vem vazia, para não confundir o utilizador.

Segurança: o modelo é guardado em joblib (formato pickle), que pode executar código
ao ser carregado. Por isso, antes de o carregar, comparamos o SHA-256 do ficheiro
com o valor gerado no treino.
"""

import hashlib
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd

from src.dominios_confianca import PROB_CONFIANCA, dominio_confianca
from src.features import FEATURE_NAMES, FEATURE_NAMES_V01, extract_features, extract_features_v01, url_signals

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_PATH = MODELS_DIR / "phishguard.joblib"
HASH_PATH = MODELS_DIR / "phishguard.joblib.sha256"
THRESHOLD = 0.5


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@lru_cache(maxsize=1)
def load_bundle(model_path: Path = MODEL_PATH, hash_path: Path = HASH_PATH) -> dict:
    if not model_path.exists():
        raise FileNotFoundError(
            f"Modelo não encontrado em {model_path}. Treine primeiro: python -m src.train"
        )
    expected = hash_path.read_text().split()[0].strip() if hash_path.exists() else None
    if expected is None or _sha256(model_path) != expected:
        raise RuntimeError("Falha na verificação de integridade do modelo (SHA-256).")
    bundle = joblib.load(model_path)
    if bundle.get("feature_names") not in (FEATURE_NAMES_V01, FEATURE_NAMES):
        raise RuntimeError("O modelo foi treinado com features diferentes das atuais.")
    return bundle


def explain(url: str, features: dict) -> list:
    """Gera as razões mostradas ao utilizador, com regras sobre o URL completo. Não depende do modelo."""
    s = url_signals(url)
    razoes = []
    if s["has_ip"]:
        razoes.append("Usa um endereço IP em vez de um domínio.")
    if s["has_at"]:
        razoes.append("Contém '@' antes do domínio, o que pode esconder o destino real.")
    if not s["has_https"]:
        razoes.append("Não usa HTTPS.")
    if s["num_subdomains"] >= 2:
        razoes.append(f"Tem {s['num_subdomains']} subdomínios.")
    if features["domain_num_hyphens"] >= 1:
        razoes.append("O domínio tem hífens (ex.: marca-segurança).")
    if features["domain_num_digits"] >= 3:
        razoes.append("O domínio tem vários dígitos.")
    if s["tld_abused"]:
        razoes.append("Usa um TLD (a terminação do domínio, ex.: .tk) frequentemente abusado em phishing.")
    if s["suspicious_words"]:
        razoes.append("Palavras típicas de phishing: " + ", ".join(s["suspicious_words"]) + ".")
    if s["url_length"] > 75:
        razoes.append(f"URL longo ({s['url_length']} caracteres).")
    if s["num_query_params"] >= 3:
        razoes.append(f"Muitos parâmetros na consulta ({s['num_query_params']}).")
    if s["has_hosting_subdomain"]:
        razoes.append("Usa um subdomínio de uma plataforma de alojamento partilhado, também comum em sites legítimos.")
    if s["has_idn"]:
        razoes.append("Tem um domínio internacionalizado (IDN), analisado localmente em punycode.")
    if s["mixed_script"]:
        razoes.append("Mistura letras de alfabetos diferentes no mesmo nome de domínio.")
    return razoes


def explain_legitimo(url: str, features: dict) -> list:
    """TAR15 - Sinais a favor de legítimo (REQ03). Não depende do modelo.

    Cada regra é o contrário de uma regra de explain(), por isso o mesmo URL nunca
    tem um sinal de risco e um sinal a favor sobre a mesma coisa.
    """
    s = url_signals(url)
    sinais = []
    if s["has_https"]:
        # HTTPS é um sinal fraco: 48,7 % do phishing também o usa (EVD15).
        sinais.append("Usa HTTPS (comum também em phishing).")
    if not s["has_ip"] and not s["has_at"]:
        sinais.append("Não contém '@' nem endereço IP.")
        # As regras seguintes só fazem sentido quando há um domínio (não um IP).
        if features["domain_num_hyphens"] == 0 and features["domain_num_digits"] == 0:
            sinais.append("O domínio não tem hífens nem dígitos.")
        if not s["tld_abused"]:
            sinais.append("O TLD (a terminação do domínio, ex.: .pt) não está na lista de TLDs abusados.")
    if not s["suspicious_words"]:
        sinais.append("Não contém palavras típicas de phishing.")
    return sinais


RAZAO_CONFIANCA = "Domínio oficial conhecido (lista de domínios de confiança)."


def predict(url: str, usar_lista: bool = True) -> dict:
    """usar_lista=False desliga a lista de domínios de confiança (só para avaliar o modelo sozinho)."""
    bundle = load_bundle()  # verifica sempre a integridade do modelo (SHA-256)
    columns = bundle["feature_names"]
    features = extract_features_v01(url) if columns == FEATURE_NAMES_V01 else extract_features(url)
    if usar_lista and dominio_confianca(url):
        # Domínio da lista de confiança: o modelo não o conhece, por isso não decide (ver dominios_confianca.py).
        prob, origem = PROB_CONFIANCA, "lista_confianca"
    else:
        X = pd.DataFrame([features], columns=columns)
        prob, origem = float(bundle["model"].predict_proba(X)[0][1]), "modelo"
    label = "phishing" if prob >= bundle.get("threshold", THRESHOLD) else "legitimo"
    razoes_legitimo = explain_legitimo(url, features) if label == "legitimo" else []
    if origem == "lista_confianca":
        razoes_legitimo.insert(0, RAZAO_CONFIANCA)
    return {
        "label": label,
        "prob": prob,
        "razoes": explain(url, features),
        # Num resultado de phishing não mostramos sinais a favor (revisão do PR #28).
        "razoes_legitimo": razoes_legitimo,
        "origem": origem,
    }
