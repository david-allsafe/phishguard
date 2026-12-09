"""TAR12 (P5) - TST10: análise em lote (REQ07), com validação (REQ04), sem rede (REQ06)
e com proteção contra CSV injection."""

import csv
import io
import socket

import pytest

from src import lote
from src.app import main


@pytest.fixture
def sem_rede(monkeypatch):
    def bloquear(*args, **kwargs):
        raise AssertionError("Tentativa de acesso à rede (viola REQ06)")
    monkeypatch.setattr(socket, "socket", bloquear)
    monkeypatch.setattr(socket, "create_connection", bloquear)
    monkeypatch.setattr(socket, "getaddrinfo", bloquear)


# Ficheiro do TST10: URLs válidos, inválidos e tentativas de fórmula.
ENTRADA_TST10 = "\n".join([
    "https://pt.wikipedia.org/wiki/Phishing",
    "http://secure-login.cgd-verify-account.xyz/update",
    "",
    "javascript:alert(1)",
    "exemplo.com",
    '=HYPERLINK("http://evil-example.tk","clique")',
    "+cmd|' /C calc'!A0",
    "@SUM(1+1)",
    "-2+3",
    "https://www.istec.pt/cursos",
]) + "\n"


def _ler_csv(texto: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(texto.lstrip("﻿"))))


def test_tst10_uma_linha_por_url_e_invalidos_marcados(sem_rede):  # TST10 / REQ07 / REQ04
    urls = lote.ler_urls(ENTRADA_TST10.encode("utf-8"), "urls.txt")
    assert len(urls) == 9  # a linha vazia é ignorada
    linhas = _ler_csv(lote.gerar_csv(lote.analisar_lote(urls)))
    assert len(linhas) == 9
    assert list(linhas[0]) == lote.CAMPOS

    validos = [x for x in linhas if not x["erro"]]
    invalidos = [x for x in linhas if x["erro"]]
    assert len(validos) == 3 and len(invalidos) == 6
    for x in validos:
        assert x["label"] in {"phishing", "legitimo"} and 0.0 <= float(x["prob"]) <= 1.0
    for x in invalidos:
        assert x["label"] == "" and x["prob"] == ""
    # A ordem do ficheiro é mantida (a análise não pára nos inválidos).
    assert linhas[-1]["url"] == "https://www.istec.pt/cursos" and not linhas[-1]["erro"]


def test_tst10_nenhuma_formula_ativa():  # TST10
    linhas = lote.analisar_lote(lote.ler_urls(ENTRADA_TST10.encode("utf-8"), "urls.txt"))
    for linha in _ler_csv(lote.gerar_csv(linhas)):
        for valor in linha.values():
            assert not valor.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r")), valor
    texto = lote.gerar_csv(linhas)
    assert "'=HYPERLINK(" in texto and "'+cmd" in texto and "'@SUM" in texto and "'-2+3" in texto


@pytest.mark.parametrize("valor, esperado", [
    ("=1+1", "'=1+1"),
    ("+1", "'+1"),
    ("-1", "'-1"),
    ("@x", "'@x"),
    ("\t=1", "'\t=1"),
    ("  =1", "'  =1"),
    ("https://www.istec.pt", "https://www.istec.pt"),
    (None, ""),
])
def test_tst10_neutralizar(valor, esperado):  # TST10
    assert lote.neutralizar(valor) == esperado


def test_tst10_limite_de_urls():  # TST10 / REQ07
    conteudo = "\n".join(f"https://exemplo{i}.pt" for i in range(lote.MAX_URLS + 1)).encode()
    with pytest.raises(lote.LoteInvalido):
        lote.ler_urls(conteudo, "urls.txt")
    assert len(lote.ler_urls(conteudo.rsplit(b"\n", 1)[0], "urls.txt")) == lote.MAX_URLS


def test_tst10_limite_de_tamanho():  # TST10 / REQ07
    with pytest.raises(lote.LoteInvalido):
        lote.ler_urls(b"a" * (lote.MAX_BYTES + 1), "urls.txt")


@pytest.mark.parametrize("conteudo, nome", [
    (b"https://www.istec.pt\n", "urls.exe"),
    ("https://www.istec.pt\n".encode("utf-16"), "urls.txt"),
    (b"\n \n", "urls.txt"),
], ids=["extensao", "nao_utf8", "vazio"])
def test_tst10_ficheiros_rejeitados(conteudo, nome):  # TST10
    with pytest.raises(lote.LoteInvalido):
        lote.ler_urls(conteudo, nome)


def test_tst10_csv_com_cabecalho():  # TST10
    conteudo = "url,nota\nhttps://www.istec.pt,escola\nhttps://pt.wikipedia.org/wiki/Phishing,\n"
    assert lote.ler_urls(conteudo.encode(), "urls.csv") == [
        "https://www.istec.pt", "https://pt.wikipedia.org/wiki/Phishing",
    ]


def test_tst10_cli_lote(tmp_path, sem_rede, capsys):  # TST10 (CLI)
    entrada = tmp_path / "urls.txt"
    saida = tmp_path / "resultados.csv"
    entrada.write_text(ENTRADA_TST10, encoding="utf-8")
    assert main(["--lote", str(entrada), "--saida", str(saida)]) == 0
    linhas = _ler_csv(saida.read_text(encoding="utf-8"))
    assert len(linhas) == 9
    assert "Com erro:        6" in capsys.readouterr().out


def test_tst10_cli_erros(tmp_path, capsys):  # TST10 (CLI)
    assert main(["--lote", str(tmp_path / "nao_existe.txt"), "--saida", str(tmp_path / "r.csv")]) == 1
    with pytest.raises(SystemExit):
        main(["--lote", str(tmp_path / "urls.txt")])  # falta --saida
    with pytest.raises(SystemExit):
        main(["https://www.istec.pt", "--lote", str(tmp_path / "urls.txt"), "--saida", "r.csv"])


def test_cli_um_url_continua_a_funcionar(capsys):  # regressão do TAR05
    assert main(["https://www.istec.pt"]) == 0
    assert "Resultado:" in capsys.readouterr().out
