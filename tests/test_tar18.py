"""TAR18 (P3) - Razões nos resultados de phishing (REQ03, TST05).

Os testes do TST05 dão um resultado "phishing" a razoes_phishing(), sem depender da decisão
do modelo publicado: assim não partem quando o modelo muda (ex.: TAR17).
"""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.tree import DecisionTreeClassifier

from src.features import FEATURE_NAMES, extract_features
from src.predict import MIN_RAZOES_PHISHING, explain, predict, razoes_modelo, razoes_phishing

EXTERNO = Path(__file__).resolve().parent.parent / "data" / "externo"
SEM_ARVORE = {"model": object(), "feature_names": FEATURE_NAMES, "threshold": 0.5}


def _urls(nome: str) -> list:
    linhas = (EXTERNO / nome).read_text(encoding="utf-8").splitlines()
    return [l.strip() for l in linhas if l.strip() and not l.startswith("#") and "://" in l]


# Regras novas da TAR18: não podem aparecer em URLs legítimos (falsos alarmes).
FRASES_NOVAS = ("encurtador", "imita outro site", "imitar a marca", "parecido com a marca")


@pytest.mark.parametrize("url", [
    "https://www.paypal.com@evil-example.tk/signin",       # '@', hífens, TLD abusado
    "http://192.168.10.5/paypal/login.php",                # IP, sem HTTPS, palavras
    "http://secure-login.cgd-verify-account.xyz/update",   # hífens, TLD abusado, palavras
    "https://ctt.pt.encomenda-pendente.com/pagar",         # domínio falso no início
    "https://www.paypa1.com/signin",                       # marca com números
    "https://www.arnazon.com/ap/signin",                   # marca com letras parecidas
])
def test_tst05_phishing_tem_pelo_menos_3_razoes(url, sem_rede):  # TST05 / REQ03 / REQ06
    # Resultado "phishing" dado e um modelo sem árvore: só contam as regras e a probabilidade.
    razoes = razoes_phishing(SEM_ARVORE, extract_features(url), url, 0.9, "modelo")
    assert len(razoes) >= MIN_RAZOES_PHISHING, razoes


def test_tst05_razoes_com_qualquer_arvore():
    # Uma árvore funda, treinada aqui, em que os domínios curtos são phishing.
    rng = np.random.default_rng(42)
    X = rng.uniform(0, 1, (2000, len(FEATURE_NAMES)))
    comprimento = FEATURE_NAMES.index("domain_length")
    X[:, comprimento] = rng.integers(1, 30, 2000)
    y = (X[:, comprimento] <= 3).astype(int)
    arvore = DecisionTreeClassifier(max_depth=12, random_state=0)
    arvore.fit(pd.DataFrame(X, columns=FEATURE_NAMES), y)
    bundle = {"model": arvore, "feature_names": FEATURE_NAMES, "threshold": 0.5}
    url = "https://t.co/AbC123xyz"
    razoes = razoes_modelo(bundle, extract_features(url), url)
    assert any("muito curto (1 carácter)" in r for r in razoes)


def test_nao_acrescenta_frases_vazias():
    # Um encurtador sem outros sinais fica com 2 razões: não se inventa uma terceira (EVD21).
    url = "https://bit.ly/3xYz9Ab"
    razoes = razoes_phishing(SEM_ARVORE, extract_features(url), url, 0.9, "modelo")
    assert len(razoes) == 2 and "encurtador" in razoes[0]


def test_aviso_de_caso_duvidoso_perto_do_limiar():
    url = "https://www.exemplo.com/"
    bundle = {**SEM_ARVORE, "threshold": 0.465}
    razoes = razoes_phishing(bundle, extract_features(url), url, 0.473, "modelo")
    assert any("perto do limiar de decisão (46,5%)" in r for r in razoes)


@pytest.mark.parametrize("url, esperado", [
    ("https://t.co/AbC123xyz", "encurtador"),
    ("https://ctt.pt.encomenda-pendente.com/pagar", "imita outro site (ctt.pt)"),
    ("https://www.paypa1.com/signin", "imitar a marca paypal"),
    ("https://www.g00gle.com/accounts", "imitar a marca google"),
    ("https://www.arnazon.com/ap/signin", "imitar a marca amazon"),
    ("https://www.rnicrosoft.com/account", "imitar a marca microsoft"),
])
def test_regras_novas(url, esperado):
    assert any(esperado in r for r in explain(url, extract_features(url)))


def test_regras_novas_sem_falsos_alarmes_nos_legitimos():
    for url in _urls("legitimos.txt") + ["https://www.paypal.com/pt/home", "https://www.istec.pt/"]:
        razoes = explain(url, extract_features(url))
        assert not any(f in r for r in razoes for f in FRASES_NOVAS), (url, razoes)


def test_razoes_do_modelo_so_no_phishing():
    r = predict("https://www.istec.pt/")
    assert r["label"] == "legitimo"
    assert not any(x.startswith(("Segundo o modelo", "O modelo estimou")) for x in r["razoes"])


def test_modelo_sem_arvore_nao_falha():
    assert razoes_modelo(SEM_ARVORE, {}, "https://t.co/x") == []


def test_razoes_sem_ponto_e_virgula():
    # A análise em lote junta as razões com "; " no CSV (lote.py).
    for url in ("https://t.co/AbC123xyz", "https://ctt.pt.encomenda-pendente.com/pagar"):
        razoes = razoes_phishing(SEM_ARVORE, extract_features(url), url, 0.9, "modelo")
        assert not any(";" in r for r in razoes)
