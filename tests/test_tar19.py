"""TAR19 (P5) - TST09 repetido na v1.0: avaliação externa com a rede bloqueada (REQ02, REQ06)."""

import json
import re

import pytest

from src.avaliar_externo import avaliar, ler_ficheiro, sha256_ficheiro
from src.evidencia_tar19 import avaliar_conjunto, criterio_d05, grupo, relatorio, sobreposicao_feeds
from src.predict import predict

URL_ATIVO = re.compile(r"https?://", re.IGNORECASE)


@pytest.fixture
def ficheiros(tmp_path):
    legit = tmp_path / "legitimos.txt"
    legit.write_text("## geral\nhttps://pt.wikipedia.org/wiki/Phishing\nhttps://www.nytimes.com/section/technology\n",
                     encoding="utf-8")
    feed = tmp_path / "phishing_openphish_2026-12-11.txt"
    feed.write_text("# comentário\n## feed_novo\n"
                    "https://conta-segura.pages.dev/login\n"
                    "https://bit.ly/3xYz9Ab\n"
                    "http://secure-login.cgd-verify-account.xyz/update\n", encoding="utf-8")
    return ler_ficheiro(legit, 0), ler_ficheiro(feed, 1)


def prever_sempre_legitimo(url, usar_lista=True):
    return {"label": "legitimo", "prob": 0.1, "razoes": [], "origem": "modelo"}


def test_tst09_v1_avaliar_usa_o_modelo_indicado(ficheiros, sem_rede):
    legit, feed = ficheiros
    rel = avaliar(legit + feed, prever=prever_sempre_legitimo)
    assert rel["metricas"]["recall"] == 0.0  # o preditor falso nunca deteta phishing
    rel10 = avaliar(legit + feed)  # por omissão, o modelo publicado (v1.0)
    assert rel10["metricas"]["n"] == 5


def test_tst09_v1_grupos_do_feed(ficheiros, sem_rede):
    legit, feed = ficheiros
    rel = avaliar(legit + feed, prever=prever_sempre_legitimo)
    grupos = {r["url"]: grupo(r) for r in rel["resultados"]}
    assert grupos["https://conta-segura.pages.dev/login"] == "feed: plataforma de alojamento"
    assert grupos["https://bit.ly/3xYz9Ab"] == "feed: encurtador"
    assert grupos["http://secure-login.cgd-verify-account.xyz/update"] == "feed: domínio próprio"
    assert grupos["https://pt.wikipedia.org/wiki/Phishing"] == "geral"


def test_tst09_v1_criterio_d05():
    assert criterio_d05({"recall": 0.9, "precisao": 0.5})["cumpre"]
    assert not criterio_d05({"recall": 0.95, "precisao": 0.49})["cumpre"]
    assert not criterio_d05({"recall": 0.709, "precisao": 0.951})["cumpre"]


def test_tst09_v1_comparacao_sem_rede_e_urls_desativados(ficheiros, sem_rede):
    legit, feed = ficheiros
    preditores = {"v0.1": prever_sempre_legitimo, "v1.0": predict}
    # PhiUSIIL simulado: só wikipedia.org existe lá, os outros domínios são "novos".
    c = avaliar_conjunto(legit + feed, preditores, {"wikipedia.org": {"legitimo"}})
    m10 = c["modelos"]["v1.0"]
    assert m10["fora_phiusiil_so_modelo"]["n"] == 4
    assert set(m10["d05_fora_phiusiil"]) == {"so_modelo", "modelo_lista"}
    assert c["modelos"]["v0.1"]["so_modelo"]["recall"] == 0.0

    r = {"data": "2026-12-11", "sklearn": "teste", "v0.1": {"limiar": 0.5, "profundidade": 10},
         "v1.0": {"limiar": 0.465, "sha256": "x"}, "ficheiros": [], "sobreposicao_feeds": None,
         "conjuntos": {"A": c, "B": c}}
    texto = relatorio(r) + json.dumps(c, ensure_ascii=False)
    # Nenhum URL ativo na evidência: todos aparecem desativados (hxxp, [.]).
    assert not URL_ATIVO.search(texto)
    assert "hxxp" in texto and "D05" in texto


def test_tst09_v1_efeito_do_limiar(ficheiros, sem_rede):
    from src.evidencia_tar19 import efeito_limiar
    from src.predict import load_bundle
    legit, feed = ficheiros
    bundle = load_bundle()
    e = efeito_limiar(legit + feed, bundle, 0.99)  # limiar alto: quase nada é detetado
    assert e["limiar_v0.1"]["vp"] <= e["limiar_v1.0"]["vp"]
    assert e["limiar_v1.0"]["phishing"] == 3
    # Nas folhas entre os dois limiares, os domínios aparecem desativados.
    assert all("[.]" in d for f in e["folhas_entre_limiares"] for d in f["dominios"])


def test_tst09_v1_sobreposicao_entre_feeds(ficheiros):
    _, feed = ficheiros
    s = sobreposicao_feeds(feed, feed[:1])
    assert s == {"urls_repetidos": 1, "dominios_novo": 1, "dominios_repetidos": 1}


def test_sha256_igual_com_crlf_e_lf(tmp_path):
    lf, crlf = tmp_path / "lf.txt", tmp_path / "crlf.txt"
    lf.write_bytes(b"## geral\nhttps://www.istec.pt/\n")
    crlf.write_bytes(b"## geral\r\nhttps://www.istec.pt/\r\n")
    assert sha256_ficheiro(lf) == sha256_ficheiro(crlf)
