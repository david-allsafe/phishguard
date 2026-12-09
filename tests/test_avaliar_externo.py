"""TAR11 (P5) - TST09: avaliação externa (REQ02) sem acesso à rede (REQ06)."""

import json
import socket

import pytest

from src.avaliar_externo import (
    avaliar,
    calcular_metricas,
    carregar_conjunto,
    desarmar,
    escrever_evidencias,
)


@pytest.fixture
def sem_rede(monkeypatch):
    def bloquear(*args, **kwargs):
        raise AssertionError("Tentativa de acesso à rede (viola REQ06)")
    monkeypatch.setattr(socket, "socket", bloquear)
    monkeypatch.setattr(socket, "create_connection", bloquear)
    monkeypatch.setattr(socket, "getaddrinfo", bloquear)


@pytest.fixture
def conjunto(tmp_path):
    """Conjunto externo pequeno, escrito no teste (data/externo/ não é versionado)."""
    (tmp_path / "legitimos.txt").write_text(
        "# comentário\n"
        "## geral\n"
        "https://pt.wikipedia.org/wiki/Phishing\n"
        "https://github.com/david-allsafe/phishguard/pull/10\n"
        "nao-e-um-url\n",
        encoding="utf-8",
    )
    (tmp_path / "adversariais.txt").write_text(
        "## arroba\n"
        "https://www.paypal.com@evil-example.tk/signin\n"
        "## subdominios_enganadores\n"
        "http://secure-login.cgd-verify-account.xyz/update\n"
        "## encurtadores\n"
        "https://bit.ly/3xYz9Ab\n",
        encoding="utf-8",
    )
    return tmp_path


def test_tst09_metricas_calculadas_corretamente():  # TST09
    m = calcular_metricas([1, 1, 1, 0, 0], [1, 1, 0, 0, 1])
    assert m["matriz_confusao"] == [[1, 1], [1, 2]]  # [[VN, FP], [FN, VP]]
    assert m["precisao"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["f1"] == pytest.approx(2 / 3, abs=1e-4)


def test_tst09_metricas_sem_divisao_por_zero():  # TST09
    m = calcular_metricas([0, 0], [0, 0])
    assert m["precisao"] == 0.0 and m["recall"] == 0.0 and m["f1"] == 0.0


def test_tst09_le_classes_e_categorias(conjunto):  # TST09
    amostras = carregar_conjunto(conjunto)
    assert len(amostras) == 6  # comentários e "##" não contam
    legit = [a for a in amostras if a["origem"] == "legitimos.txt"]
    assert all(a["classe"] == 0 for a in legit)
    assert {a["categoria"] for a in amostras if a["classe"] == 1} == {
        "arroba", "subdominios_enganadores", "encurtadores",
    }


def test_tst09_avaliacao_externa_sem_rede(conjunto, tmp_path, sem_rede):  # TST09 / REQ02 / REQ06
    rel = avaliar(carregar_conjunto(conjunto))
    m = rel["metricas"]
    # O URL inválido é marcado e não entra nas métricas.
    assert len(rel["invalidos"]) == 1 and m["n"] == 5
    assert sum(sum(linha) for linha in m["matriz_confusao"]) == 5
    for chave in ("precisao", "recall", "f1"):
        assert 0.0 <= m[chave] <= 1.0
    # Todos os falsos negativos têm um padrão que explica a falha.
    assert all(fn["padrao"] for fn in rel["falsos_negativos"])

    saida = tmp_path / "evidencias"
    info = {"data": "2026-12-09", "modelo": "teste", "limiar": 0.5, "ficheiros": []}
    ficheiros = escrever_evidencias(rel, saida, info)
    assert all(f.exists() for f in ficheiros)
    # Nas evidências os URLs aparecem desarmados (não clicáveis).
    dados = json.loads((saida / "EVD05_avaliacao_externa.json").read_text(encoding="utf-8"))
    urls = [x["url"] for chave in ("falsos_negativos", "falsos_positivos", "invalidos") for x in dados[chave]]
    assert urls and not any(u.startswith(("http://", "https://")) for u in urls)


def test_tst09_erro_no_predict_nao_para_a_avaliacao(conjunto, monkeypatch):  # TST09
    import src.avaliar_externo as ae
    original = ae.predict

    def predict_com_falha(url, **kwargs):
        if "bit.ly" in url:
            raise RuntimeError("falha simulada")
        return original(url, **kwargs)

    monkeypatch.setattr(ae, "predict", predict_com_falha)
    rel = avaliar(carregar_conjunto(conjunto))
    assert rel["metricas"]["n"] == 4  # os outros URLs continuam a ser avaliados
    assert any("falha simulada" in e["erro"] for e in rel["invalidos"])


def test_tst09_sobreposicao_com_phiusiil(conjunto, tmp_path, sem_rede):  # TST09
    from src.avaliar_externo import sobreposicao
    rel = avaliar(carregar_conjunto(conjunto))
    # Simula um PhiUSIIL que já tem wikipedia.org (legítimo) e bit.ly (phishing).
    sob = sobreposicao(rel, {"wikipedia.org": {"legitimo"}, "bit.ly": {"phishing"}})
    assert sob["no_phiusiil"]["n"] == 2
    assert sob["fora_do_phiusiil"]["n"] == rel["metricas"]["n"] - 2
    assert {d["dominio"] for d in sob["dominios_repetidos"]} == {"wikipedia.org", "bit.ly"}

    saida = tmp_path / "evid"
    info = {"data": "2026-12-09", "modelo": "teste", "limiar": 0.5, "ficheiros": [], "sobreposicao": sob}
    escrever_evidencias(rel, saida, info)
    texto = (saida / "EVD05_avaliacao_externa.md").read_text(encoding="utf-8")
    assert "Sobreposição com o PhiUSIIL" in texto and "`bit[.]ly`" in texto


def test_tst09_metricas_so_modelo_e_com_lista(conjunto, sem_rede):  # TST09 (revisão do PR #32)
    rel = avaliar(carregar_conjunto(conjunto))
    com_lista = rel["metricas_com_lista"]
    # wikipedia.org e github.com estão na lista: com a lista é ela que decide.
    assert com_lista["decididos_pela_lista"] == 2
    assert com_lista["n"] == rel["metricas"]["n"]
    wiki = next(r for r in rel["resultados"] if "wikipedia" in r["url"])
    assert wiki["origem"] == "lista_confianca" and wiki["pred_lista"] == 0


def test_tst09_padrao_idn_unicode():  # TST09
    from src.avaliar_externo import padrao_falha
    assert padrao_falha("https://pаypal.com/signin", "idn_unicode").startswith("IDN em Unicode")


def test_tst09_desarmar_url():  # TST09
    assert desarmar("https://bit.ly/abc") == "hxxps://bit[.]ly/abc"
