"""TAR18 (P3) - Razões nos resultados de phishing (REQ03, TST05)."""

from pathlib import Path

import pytest

from src import predict as predict_mod
from src.features import extract_features
from src.predict import MIN_RAZOES_PHISHING, explain, predict, razoes_modelo

EXTERNO = Path(__file__).resolve().parent.parent / "data" / "externo"


def _urls(nome: str) -> list:
    linhas = (EXTERNO / nome).read_text(encoding="utf-8").splitlines()
    return [l.strip() for l in linhas if l.strip() and not l.startswith("#")]


# Regras novas da TAR18: não podem aparecer em URLs legítimos (falsos alarmes).
FRASES_NOVAS = ("encurtador", "imita outro site", "imitar a marca", "parecido com a marca")


def test_tst05_phishing_tem_pelo_menos_3_razoes(sem_rede):  # TST05 / REQ03 / REQ06
    urls = _urls("adversariais.txt") + _urls("legitimos.txt") + [
        "http://192.168.10.5/paypal/login.php",
        "https://www.paypal.com@evil-example.tk/signin",
        "http://secure-login.cgd-verify-account.xyz/update",
    ]
    phishing = [(u, predict(u)) for u in urls if "://" in u]
    phishing = [(u, r) for u, r in phishing if r["label"] == "phishing"]
    assert len(phishing) >= 30  # o teste tem de cobrir muitos resultados de phishing
    poucas = [(u, r["razoes"]) for u, r in phishing if len(r["razoes"]) < MIN_RAZOES_PHISHING]
    assert poucas == []


@pytest.mark.parametrize("url, esperado", [
    ("https://t.co/AbC123xyz", "encurtador"),
    ("https://ctt.pt.encomenda-pendente.com/pagar", "imita outro site (ctt.pt)"),
    ("https://www.paypa1.com/signin", "imitar a marca paypal"),
    ("https://www.g00gle.com/accounts", "imitar a marca google"),
    ("https://www.rnicrosoft.com/account", "parecido com a marca microsoft"),
])
def test_regras_novas(url, esperado):
    assert any(esperado in r for r in explain(url, extract_features(url)))


def test_regras_novas_sem_falsos_alarmes_nos_legitimos():
    for url in _urls("legitimos.txt") + ["https://www.paypal.com/pt/home", "https://www.istec.pt/"]:
        razoes = explain(url, extract_features(url)) if "://" in url else []
        assert not any(f in r for r in razoes for f in FRASES_NOVAS), (url, razoes)


def test_razoes_do_modelo_so_no_phishing():
    r = predict("https://www.istec.pt/")
    assert r["label"] == "legitimo"
    assert not any(x.startswith(("Segundo o modelo", "O modelo estimou")) for x in r["razoes"])


def test_razoes_do_modelo_explicam_o_caminho_da_arvore():
    url = "https://t.co/AbC123xyz"
    bundle = predict_mod.load_bundle()
    razoes = razoes_modelo(bundle, extract_features(url), url)
    assert razoes and all(x.startswith("Segundo o modelo") for x in razoes)
    assert any("muito curto (1 carácter)" in x for x in razoes)


def test_ultimo_recurso_com_a_probabilidade(monkeypatch):
    # Sem passos do modelo, a probabilidade completa as razões.
    monkeypatch.setattr(predict_mod, "razoes_modelo", lambda *a, **k: [])
    r = predict("https://www.1inkedin.com/login")
    assert r["label"] == "phishing"
    assert any(x.startswith("O modelo estimou uma probabilidade") for x in r["razoes"])


def test_modelo_sem_arvore_nao_falha():
    # A TAR17 pode trocar o modelo: sem árvore, não há passos para explicar.
    assert razoes_modelo({"model": object(), "feature_names": []}, {}, "https://t.co/x") == []


def test_razoes_sem_ponto_e_virgula():
    # A análise em lote junta as razões com "; " no CSV (lote.py).
    for url in ("https://t.co/AbC123xyz", "https://ctt.pt.encomenda-pendente.com/pagar"):
        assert not any(";" in r for r in predict(url)["razoes"])
