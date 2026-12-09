"""Lista de domínios de confiança: os sites oficiais têm risco < 3 % e as imitações
NUNCA podem passar pela lista."""

import pytest

from src.dominios_confianca import DOMINIOS_CONFIANCA, dominio_confianca, dominio_registado
from src.predict import RAZAO_CONFIANCA, predict


def test_entradas_da_lista_sao_dominios_registados():
    # Cada entrada tem de ser exatamente o domínio registado (apanha erros de escrita).
    for dominio in DOMINIOS_CONFIANCA:
        assert dominio_registado(f"https://www.{dominio}/") == dominio, dominio


@pytest.mark.parametrize("url", [
    "https://pt.wikipedia.org/wiki/Phishing",
    "https://www.istec.pt/cursos/ctesp/",
    "https://www.cgd.pt/Particulares/Pages/Particulares_v2.aspx",
    "https://www.sns24.gov.pt/servico/",
    "https://accounts.google.com/signin/v2/identifier",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://www.paypal.com/signin",
    "https://github.com/david-allsafe/phishguard/pull/10",
])
def test_dominio_oficial_tem_risco_abaixo_de_3_porcento(url):
    r = predict(url)
    assert r["label"] == "legitimo"
    assert r["prob"] < 0.03
    assert r["origem"] == "lista_confianca"
    assert r["razoes_legitimo"][0] == RAZAO_CONFIANCA


@pytest.mark.parametrize("url", [
    "https://paypal.com.secure-account.ru/signin",        # subdomínio enganador
    "https://www.paypal.com@evil-example.tk/signin",      # '@' esconde o destino
    "https://www.paypa1.com/signin",                      # homóglifo
    "https://www.cgd-pt.com/caixadirecta",                # imitação com hífen
    "https://www.cgd.pt.netcaixa-acesso.com/login",       # marca no subdomínio
    "https://xn--pypal-4ve.com/signin",                   # punycode
    "https://pаypal.com/signin",                     # IDN com 'а' cirílico
    "https://roblox.com.gr/games/1",                      # marca com outro TLD
    "https://sites.google.com/view/conta-cgd",            # conteúdo de utilizadores
    "https://docs.google.com/forms/d/e/abc/viewform",     # formulário de utilizadores
    "https://forms.office.com/r/abc123",                  # formulário de utilizadores
    "https://onedrive.live.com/redir?resid=abc",          # ficheiros de utilizadores
    "https://www.google.com/url?q=https://evil-example.tk",       # redirecionamento aberto
    "https://www.google.com/url?q=https%3A%2F%2Fevil-example.tk", # o mesmo, codificado
    "https://facebook-login-login.blogspot.com/",         # plataforma de alojamento
    "http://192.168.10.5/paypal/login.php",               # IP
    "https://forum.vodafone.pt/t5/conta/td-p/1",          # fórum de utilizadores
    "https://gist.github.com/utilizador/abc123",          # ficheiros de utilizadores
    "https://l.facebook.com/l.php?u=evil-example.tk",     # redirecionador
    "https://www.dges.gov.pt/",                           # retirado na verificação
    "https://www.cp.pt/",                                 # retirado na verificação
    "https://www.google.com/amp/s/evil-login.example/",   # redirecionamento sem http (revisão do PR #32)
    "https://www.youtube.com/redirect?q=evil-login.example",  # idem
    "https://www.youtube.com/redirect?q=evil-login.example%2Fconta",  # codificado
    "https://www.linkedin.com/redir/redirect?url=paypal.com.secure-account.ru",
    "https://www.google.com/amp/s/192.168.1.5/login",     # IP no caminho (2.ª revisão do PR #32)
    "https://www.youtube.com/redirect?q=10.0.0.7%2Flogin",  # IP na consulta, codificado
])
def test_imitacoes_nao_passam_pela_lista(url):
    assert not dominio_confianca(url)
    assert predict(url)["origem"] == "modelo"


@pytest.mark.parametrize("url", [
    "https://www.cgd.pt/Particulares/Pages/Particulares_v2.aspx",  # extensão de ficheiro
    "https://pt.wikipedia.org/wiki/Ficheiro:Logo.svg",
    "https://www.python.org/downloads/release/python-3130/",
    "https://www.istec.pt/index.php",
])
def test_ficheiros_no_caminho_nao_contam_como_dominio(url):
    assert dominio_confianca(url)


def test_dominio_fora_da_lista_usa_o_modelo():
    r = predict("http://secure-login.cgd-verify-account.xyz/update")
    assert r["origem"] == "modelo" and r["label"] == "phishing"
