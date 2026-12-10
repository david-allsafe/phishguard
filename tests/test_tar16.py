"""TST11. A extração, a preparação de dados e a previsão são verificadas sem rede."""

import socket

import idna
import joblib
import pandas as pd
import pytest

from src import predict as previsao
from src.evidencia_tar16 import SAIDA, relatorio
from src.features import (
    FEATURE_NAMES, FEATURE_NAMES_V01, extract_features, extract_features_v01, model_domain, url_signals, TAR16_SIGNAL_NAMES,
)
from src.train import load_dataset

pytestmark = pytest.mark.usefixtures("sem_rede")


def test_controlo_do_bloqueio():
    with pytest.raises(AssertionError, match="REQ06"):
        socket.getaddrinfo("exemplo.invalid", 443)
    with pytest.raises(AssertionError, match="REQ06"):
        socket.socket()


@pytest.mark.parametrize("plataforma", [
    "blogspot.com", "pages.dev", "vercel.app", "weebly.com", "github.io",
])
def test_nome_do_cliente_em_alojamento(plataforma):
    nome = "login-27"
    f = url_signals(f"https://www.{nome}.{plataforma}/")
    assert f["has_hosting_subdomain"] == 1
    assert f["hosting_subdomain_length"] == len(nome)
    assert f["hosting_subdomain_num_digits"] == 2
    assert f["hosting_subdomain_has_suspicious_word"] == 1
    assert model_domain(f"https://outro.{nome}.{plataforma}") == plataforma


@pytest.mark.parametrize("host", [
    "pages.dev", "www.pages.dev", "equipa.pages.dev.example.org", "equipa.pages.com",
])
def test_correspondencia_exata_da_plataforma(host):
    f = url_signals(f"https://{host}/")
    assert all(f[key] == 0 for key in ("has_hosting_subdomain", "hosting_subdomain_length",
                                      "hosting_subdomain_num_digits", "hosting_subdomain_has_suspicious_word"))


@pytest.mark.parametrize("host", ["www.example.org", "conta.pages.dev", "café.pt", "192.0.2.9"])
def test_invariancia_ao_caminho_esquema_porta_e_consulta(host):
    base = extract_features(f"https://{host}")
    alternativo = f"http://aluno@{host}:8080/ctt/123/café?login=microsoft#secção"
    assert extract_features(alternativo) == base
    assert model_domain(alternativo) == model_domain(f"https://{host}")


def test_subdominios_fora_das_plataformas():
    base = extract_features("https://example.org")
    assert extract_features("https://café.login2.example.org/ctt") == base


@pytest.mark.parametrize(("host", "mistura"), [
    ("café.pt", 0), ("αλφα.gr", 0), ("cаsa.pt", 1),  # o primeiro «а» de cаsa é cirílico
    ("cаsa.pages.dev", 1), ("café.рф", 0),           # alfabetos em rótulos separados
])
def test_idn_unicode_e_punycode(host, mistura):
    ascii_host = idna.encode(host, uts46=True).decode("ascii")
    f = url_signals(f"https://{host}")
    ascii_signals = url_signals(f"https://{ascii_host}")
    assert all(f[key] == ascii_signals[key] for key in TAR16_SIGNAL_NAMES)
    assert f["has_idn"] == 1 and f["mixed_script"] == mistura


def test_idn_apenas_nos_sinais_descritivos():
    assert extract_features("https://café.pt")["domain_length"] == 4
    assert extract_features_v01("https://café.pt")["domain_length"] == 4
    assert url_signals("https://xn--.pt")["has_idn"] == 0


@pytest.mark.parametrize(("host", "distancia"), [
    ("paypal.pt", 0), ("microsft.pt", 1), ("cttt.pt", 1),
    ("cgg.pt", 1), ("millennium.pt", 0),
    ("[2001:db8::1]", -1), ("192.0.2.5", -1),
])
def test_distancia_de_edicao(host, distancia):
    assert extract_features(f"https://{host}/")["brand_edit_distance"] == distancia


def test_chave_de_agrupamento_no_treino(tmp_path):
    ficheiro = tmp_path / "amostra.csv"
    urls = [
        ("https://café.pt", 1), ("https://xn--caf-dma.pt/loja", 1),
        ("https://um.pages.dev/a", 1), ("https://sub.um.pages.dev/b", 1),
        ("https://dois.pages.dev", 0),
        ("https://tres.pages.dev", 1), ("https://outro.tres.pages.dev", 0),
        ("https://quatro.pages.dev", 0), ("https://quatro.pages.dev", 1),
    ]
    pd.DataFrame(urls, columns=["URL", "label"]).to_csv(ficheiro, index=False)
    X, y, info = load_dataset(ficheiro)
    assert list(X) == FEATURE_NAMES and y.tolist() == [0, 0]
    assert info["dominios_contraditorios_removidos"] == 1
    X_antigo, y_antigo, info_antigo = load_dataset(ficheiro, legacy=True)
    assert list(X_antigo) == FEATURE_NAMES_V01 and len(X_antigo) == 2
    pd.testing.assert_frame_equal(X[FEATURE_NAMES_V01], X_antigo)
    pd.testing.assert_series_equal(y, y_antigo)
    assert info == info_antigo


@pytest.mark.parametrize(("colunas", "extrator"), [
    (FEATURE_NAMES_V01, extract_features_v01), (FEATURE_NAMES, extract_features),
], ids=["v01", "v10"])
def test_dois_esquemas_e_ordem_na_previsao(monkeypatch, colunas, extrator):
    url = "https://café.pages.dev/loja"
    esperado = extrator(url)
    assert list(esperado) == colunas

    class ModeloDeControlo:
        def predict_proba(self, X):
            assert list(X) == colunas
            assert X.iloc[0].to_dict() == esperado
            return [[0.75, 0.25]]

    pacote = {"model": ModeloDeControlo(), "feature_names": colunas}
    monkeypatch.setattr(previsao, "load_bundle", lambda: pacote)
    assert previsao.predict(url, usar_lista=False)["prob"] == 0.25


def test_esquema_desconhecido_rejeitado(tmp_path):
    modelo = tmp_path / "controlo.joblib"
    assinatura = tmp_path / "controlo.sha256"
    joblib.dump({"feature_names": list(reversed(FEATURE_NAMES))}, modelo)
    assinatura.write_text(previsao._sha256(modelo), encoding="utf-8")
    with pytest.raises(RuntimeError, match="features diferentes"):
        previsao.load_bundle.__wrapped__(modelo, assinatura)


def test_evd19_reprodutivel_sem_rede():
    texto = relatorio()
    # O suplemento pode incluir os oito casos privados, a tabela de erros é sempre a mesma.
    secao = "## Restantes exemplos disponíveis"
    tabela = texto.split("## Falsos negativos e falsos positivos")[1].split(secao)[0]
    guardado = SAIDA.read_text(encoding="utf-8")
    assert tabela == guardado.split("## Falsos negativos e falsos positivos")[1].split(secao)[0]
    assert texto.count("| FN") == 81 and texto.count("| FP") == 2


def test_feed_de_outra_data_rejeitado(tmp_path):
    feed = tmp_path / "amostra.txt"
    feed.write_text("https://example.org\n", encoding="utf-8")
    with pytest.raises(ValueError, match="amostra da EVD05"):
        relatorio(feed)


@pytest.mark.parametrize("plataforma", ["github.io", "blogspot.com", "pages.dev", "vercel.app"])
def test_subdominio_nao_entra_no_modelo_por_colunas_derivadas(plataforma):
    base = extract_features(f"https://{plataforma}")
    for sub in ("david-allsafe", "login123", "ctt", "café", "cаsa"):
        url = f"https://{sub}.{plataforma}/contactos"
        assert extract_features(url) == base
        assert model_domain(url) == plataforma
        assert url_signals(url)["has_hosting_subdomain"] == 1
    assert set(TAR16_SIGNAL_NAMES[:-1]).isdisjoint(base)


def test_caracteristicas_originais_sem_normalizacao_idna_adicional():
    for host in ("café.pt", "xn--caf-dma.pt", "cаsa.pt"):
        url = "https://" + host
        novo = extract_features(url)
        assert {k: novo[k] for k in FEATURE_NAMES_V01} == extract_features_v01(url)


def test_explicacao_apresenta_sinais_sem_decidir_a_classificacao():
    url = "https://cаsa.github.io/contactos"
    razoes = previsao.explain(url, extract_features(url))
    assert any("alojamento partilhado" in r for r in razoes)
    assert any("IDN" in r for r in razoes)
    assert any("alfabetos" in r for r in razoes)


def test_recusa_esquema_de_18_colunas_substituido(tmp_path):
    modelo = tmp_path / "antigo.joblib"
    assinatura = tmp_path / "antigo.sha256"
    joblib.dump({"feature_names": FEATURE_NAMES_V01 + TAR16_SIGNAL_NAMES}, modelo)
    assinatura.write_text(previsao._sha256(modelo), encoding="utf-8")
    with pytest.raises(RuntimeError, match="features diferentes"):
        previsao.load_bundle.__wrapped__(modelo, assinatura)
