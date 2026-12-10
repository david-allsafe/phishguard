"""TAR06 (P2/P3) - Ligação entre o modelo e a aplicação.

Contrato: predict(url: str) -> {"label": "phishing" | "legitimo", "prob": float,
                                "razoes": list[str], "razoes_legitimo": list[str],
                                "origem": "modelo" | "lista_confianca"}
"prob" é a probabilidade estimada de o URL ser phishing (0 a 1).
"origem" diz quem decidiu: o modelo ou a lista de domínios de confiança (dominios_confianca.py).
predict(url, usar_lista=False) desliga a lista; serve só para avaliar o modelo sozinho (TAR11).
"razoes" são os sinais de risco; "razoes_legitimo" são os sinais a favor de legítimo (TAR15).
Quando o resultado é phishing, "razoes_legitimo" vem vazia, para não confundir o utilizador.
TAR18: quando o resultado é phishing, "razoes" tem pelo menos 3 razões sempre que há forma honesta de as dar
(ver razoes_phishing() e EVD21).

Segurança: o modelo é guardado em joblib (formato pickle), que pode executar código
ao ser carregado. Por isso, antes de o carregar, comparamos o SHA-256 do ficheiro
com o valor gerado no treino.
"""

import hashlib
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
from rapidfuzz.distance import Levenshtein

from src.dominios_confianca import PROB_CONFIANCA, dominio_confianca
from src.features import (
    BRANDS, FEATURE_NAMES, FEATURE_NAMES_V01, extract_features, extract_features_v01, split_domain, url_signals,
)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_PATH = MODELS_DIR / "phishguard.joblib"
HASH_PATH = MODELS_DIR / "phishguard.joblib.sha256"
THRESHOLD = 0.5
MIN_RAZOES_PHISHING = 3  # TAR18 / REQ03
MIN_AUMENTO_MODELO = 0.03  # só mostramos características que subiram o risco pelo menos 3 pontos

# TAR18 - Serviços de encurtamento de URLs: o destino real fica escondido.
SHORTENERS = frozenset({
    "bit.ly", "buff.ly", "cutt.ly", "goo.gl", "is.gd", "ow.ly", "rb.gy", "s.id",
    "shorturl.at", "t.co", "t.ly", "tiny.cc", "tinyurl.com",
})
# Números usados no lugar de letras para imitar uma marca (ex.: paypa1, g00gle).
_NUMEROS_POR_LETRAS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
# Pares de letras que, juntas, parecem outra (ex.: arnazon = amazon).
_LETRAS_PARECIDAS = (("rn", "m"), ("vv", "w"), ("cl", "d"))
# TLDs que, no início do endereço, fazem parecer outro site (ex.: ctt.pt.encomenda-pendente.com).
_TLDS_IMITADOS = {"pt", "com", "net", "org", "gov", "br", "es"}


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
    razoes.extend(_razoes_imitacao(url))
    return razoes


def _marca_imitada(dominio: str) -> tuple[str, str] | None:
    """TAR18 - Devolve (marca, tipo) se o domínio imitar uma marca de BRANDS.
    tipo: "numeros" (paypa1), "letras" (arnazon: "rn" parece "m") ou "parecido" (rnicrosoft)."""
    if not dominio or dominio in BRANDS:
        return None  # o nome exato da marca não é uma imitação
    trocado = dominio.translate(_NUMEROS_POR_LETRAS)
    for candidato in (trocado, trocado.replace("l", "i")):
        if candidato in BRANDS and candidato != dominio:
            return candidato, "numeros"
    for parecido, real in _LETRAS_PARECIDAS:
        if parecido in dominio and dominio.replace(parecido, real) in BRANDS:
            return dominio.replace(parecido, real), "letras"
    marca = min(BRANDS, key=lambda b: Levenshtein.distance(dominio, b))
    distancia = Levenshtein.distance(dominio, marca)
    # Só para marcas compridas, para não confundir domínios curtos legítimos com marcas curtas.
    if (distancia == 1 and len(marca) >= 5) or (distancia == 2 and len(marca) >= 8):
        return marca, "parecido"
    return None


def _razoes_imitacao(url: str) -> list:
    """TAR18 - Encurtadores, domínios falsos no início do endereço e marcas imitadas."""
    sub, dominio, sufixo = split_domain(url)
    if not dominio or not sufixo:
        return []  # endereço IP ou domínio inválido
    registado = f"{dominio}.{sufixo}"
    razoes = []
    if registado in SHORTENERS:
        razoes.append("É um encurtador de endereços: o destino real fica escondido e só se veria abrindo o URL.")
    partes = [p for p in sub.split(".") if p and p != "www"]
    # Só quando o início acaba num TLD (ex.: ctt.pt.): um subdomínio com o nome de uma marca
    # também existe em sites legítimos (ex.: microsoft.sharepoint.com).
    if len(partes) >= 2 and partes[-1] in _TLDS_IMITADOS:
        razoes.append(
            f"O início do endereço imita outro site ({'.'.join(partes)}), "
            f"mas o domínio verdadeiro é {registado}."
        )
    imitada = _marca_imitada(dominio.casefold())
    if imitada:
        marca, tipo = imitada
        if tipo == "numeros":
            razoes.append(f"Troca letras por números para imitar a marca {marca} ({dominio}).")
        elif tipo == "letras":
            razoes.append(f"Usa letras que, juntas, parecem outra para imitar a marca {marca} ({dominio}).")
        else:
            razoes.append(f"O nome do domínio ({dominio}) é parecido com a marca {marca}.")
    return razoes


def _frase_modelo(feature: str, maior: bool, valor: float, sufixo: str) -> str | None:
    """Traduz um passo da Árvore de Decisão. None quando o passo não se explica bem
    ao utilizador ou quando já existe uma regra em explain() sobre o mesmo sinal."""
    n = int(valor)
    if feature == "domain_length":
        tamanho = "1 carácter" if n == 1 else f"{n} caracteres"
        return (f"o nome do domínio é longo ({tamanho})" if maior
                else f"o nome do domínio é muito curto ({tamanho})")
    if feature == "domain_num_digits" and maior and valor < 3:  # 3 ou mais já é uma regra
        return "o nome do domínio tem 1 dígito" if n == 1 else f"o nome do domínio tem {n} dígitos"
    if feature == "domain_digit_ratio" and maior:
        return "o nome do domínio tem muitos dígitos em relação às letras"
    if feature == "domain_vowel_ratio" and not maior:
        return f"o nome do domínio tem poucas vogais ({valor:.0%} das letras)"
    if feature == "domain_entropy":
        return ("o nome do domínio mistura muitos caracteres diferentes" if maior
                else "o nome do domínio tem pouca variedade de caracteres")
    if feature == "tld_num_labels" and maior:
        return f"a terminação do domínio tem várias partes (.{sufixo})"
    if feature == "brand_edit_distance" and not maior and valor >= 0:
        return "o nome do domínio é parecido com uma marca conhecida"
    return None


def razoes_modelo(bundle: dict, features: dict, url: str, maximo: int = 2) -> list:
    """TAR18 - Os passos da Árvore de Decisão que mais aumentaram o risco, em português.

    Cada nó da árvore tem a proporção de phishing dos exemplos de treino que lá chegaram.
    Somamos, por característica, o quanto os passos do caminho aumentaram essa proporção:
    numa árvore funda a mesma característica aparece em vários passos pequenos.
    Funciona com qualquer árvore; com outro tipo de modelo devolve uma lista vazia.
    """
    modelo = bundle["model"]
    arvore = getattr(modelo, "tree_", None)
    if arvore is None:
        return []
    colunas = bundle["feature_names"]
    X = pd.DataFrame([features], columns=colunas)
    caminho = modelo.decision_path(X).indices
    classe = list(modelo.classes_).index(1)

    def prop_phishing(no: int) -> float:
        valores = arvore.value[no][0]
        return valores[classe] / valores.sum()

    soma, maior_passo, limites = {}, {}, {}
    for no, seguinte in zip(caminho[:-1], caminho[1:]):
        feature = colunas[arvore.feature[no]]
        aumento = prop_phishing(seguinte) - prop_phishing(no)
        soma[feature] = soma.get(feature, 0.0) + aumento
        valor = float(features[feature])
        minimo, maximo_ = limites.get(feature, (None, None))
        if valor > arvore.threshold[no]:
            minimo = arvore.threshold[no] if minimo is None else max(minimo, arvore.threshold[no])
        else:
            maximo_ = arvore.threshold[no] if maximo_ is None else min(maximo_, arvore.threshold[no])
        limites[feature] = (minimo, maximo_)
        # A direção que conta é a do passo que mais aumentou o risco nesta característica.
        if aumento > maior_passo.get(feature, (0.0, False))[0]:
            maior_passo[feature] = (aumento, valor > arvore.threshold[no])

    _, _, sufixo = split_domain(url)
    passos = []
    for feature, total in soma.items():
        if total < MIN_AUMENTO_MODELO or feature not in maior_passo:
            continue
        minimo, maximo_ = limites[feature]
        if feature == "domain_length" and minimo is not None and maximo_ is not None and minimo >= 3:
            continue  # comprimento a meio de um intervalo (ex.: 6 a 10): não é "curto" nem "longo"
        frase = _frase_modelo(feature, maior_passo[feature][1], float(features[feature]), sufixo)
        if frase:
            passos.append((total, frase))
    frases = [f for _, f in sorted(passos, key=lambda p: p[0], reverse=True)]
    return [f"Segundo o modelo, {f}, o que é mais comum nos domínios de phishing do treino." for f in frases[:maximo]]


def _razao_probabilidade(prob: float, limiar: float) -> str:
    """Último recurso: a probabilidade do modelo, com o aviso de caso duvidoso perto do limiar."""
    if prob - limiar < 0.05:
        limiar_txt = f"{limiar * 100:.1f}".replace(".", ",")
        return (f"O modelo estimou uma probabilidade de phishing de {prob:.0%}, perto do limiar de "
                f"decisão ({limiar_txt}%): é um caso duvidoso.")
    return f"O modelo estimou uma probabilidade de phishing de {prob:.0%} a partir do nome do domínio."


def razoes_phishing(bundle: dict, features: dict, url: str, prob: float, origem: str) -> list:
    """TAR18 (REQ03) - Razões de um resultado de phishing: pelo menos MIN_RAZOES_PHISHING.

    1. As regras de explain(), sobre o URL completo.
    2. Os passos do modelo que mais aumentaram o risco (só quando foi o modelo a decidir).
    3. Último recurso: a probabilidade estimada pelo modelo (com aviso se estiver perto do limiar).
    Nalguns casos duvidosos não há forma honesta de chegar a 3: ver EVD21.
    """
    razoes = explain(url, features)
    if origem == "modelo":
        # Pelo menos 2 passos do modelo, ou os que faltarem para chegar ao mínimo.
        razoes += razoes_modelo(bundle, features, url, maximo=max(2, MIN_RAZOES_PHISHING - 1 - len(razoes)))
    if len(razoes) < MIN_RAZOES_PHISHING:
        razoes.append(_razao_probabilidade(prob, bundle.get("threshold", THRESHOLD)))
    # Não acrescentamos frases vazias: se ainda houver menos de 3, fica registado na EVD21.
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
    if label == "phishing":
        razoes = razoes_phishing(bundle, features, url, prob, origem)  # TAR18: pelo menos 3
    else:
        razoes = explain(url, features)
    return {
        "label": label,
        "prob": prob,
        "razoes": razoes,
        # Num resultado de phishing não mostramos sinais a favor (revisão do PR #28).
        "razoes_legitimo": razoes_legitimo,
        "origem": origem,
    }
