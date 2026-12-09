"""Lista de domínios de confiança (acordado com o coordenador, 2026-12-09).

Porquê: o modelo só vê 11 características do domínio registado e não sabe que
wikipedia.org ou cgd.pt são sites reais. Dava 35-44 % de probabilidade de phishing
a sites legítimos muito conhecidos (ver TAR11/EVD05). Para estes domínios, a
probabilidade real de um URL ser phishing é muito inferior a 3 %, por isso a
app devolve PROB_CONFIANCA em vez da previsão do modelo.

Critérios para entrar na lista (todos obrigatórios):
1. É o domínio oficial de uma organização conhecida (Estado português, bancos,
   correios e serviços muito usados), confirmado numa fonte (ver "Verificação").
2. Os subdomínios são controlados pela própria organização. Plataformas onde
   qualquer pessoa cria páginas (blogspot.com, pages.dev, vercel.app, github.io,
   sharepoint.com, dropbox.com...) NUNCA entram.
3. Quando a organização também aloja conteúdo de utilizadores num subdomínio
   (ex.: sites.google.com, forms.office.com), esse subdomínio fica excluído.

Regras de segurança da verificação:
- Compara o domínio registado EXATO (ex.: "paypal.com"). Não chega conter o nome:
  paypal.com.conta-segura.ru, paypa1.com e paypal.com@evil.tk não passam.
- IPs e domínios com caracteres não ASCII (IDN, ex.: "а" cirílico) nunca passam.
- Se o caminho ou a consulta contiverem outro URL ou algo com aspeto de domínio
  (ex.: google.com/url?q=https://..., google.com/amp/s/evil.example/,
  youtube.com/redirect?q=evil.example, google.com/amp/s/192.168.1.5/), pode ser um redirecionamento aberto e a lista
  não se aplica. Extensões de ficheiro (.html, .aspx, .jpg...) não contam como domínio.

Verificação (2026-12-09): lista inicial escrita à mão (P5) e depois confirmada
domínio a domínio, sem abrir URLs suspeitos:
- página oficial de cada organização (título, marca e, nos bancos, o n.º de registo
  no Banco de Portugal no rodapé) e/ou caixa de informação da Wikipédia ("Sítio oficial");
- bportugal.pt, cmvm.pt e diariodarepublica.pt: o site bloqueia leitores automáticos,
  confirmados só pela Wikipédia; microsoftonline.com: login.microsoftonline.com
  redireciona para office.com (Microsoft).
Retirados por não ter sido possível confirmar: dges.gov.pt (a DGES foi substituída
pelo IES e o site é agora só uma página de aviso), eportugal.gov.pt (certificado
expirado), seg-social.pt (página sem conteúdo verificável), cp.pt (página sem
conteúdo verificável), amazon.es e bbc.co.uk (site não respondeu).
Subdomínios com conteúdo de utilizadores encontrados e excluídos: observar.ipma.pt,
forum.vodafone.pt, commons/upload.wikimedia.org, gist.github.com, test.pypi.org,
addons/support.mozilla.org e os redirecionadores l.facebook.com e l.instagram.com.
Qualquer domínio novo tem de ser confirmado da mesma forma antes de entrar.
"""

import re
from urllib.parse import unquote, urlsplit

from src.features import _host, _is_ip, split_domain

PROB_CONFIANCA = 0.01  # muito abaixo de 3 %

# domínio registado -> subdomínios excluídos (alojam conteúdo criado por utilizadores)
DOMINIOS_CONFIANCA: dict[str, frozenset] = {
    # Estado português
    "portaldasfinancas.gov.pt": frozenset(),
    "autenticacao.gov.pt": frozenset(),
    "sns24.gov.pt": frozenset(),
    "sns.gov.pt": frozenset(),
    "diariodarepublica.pt": frozenset(),
    "bportugal.pt": frozenset(),
    "cmvm.pt": frozenset(),
    "ipma.pt": frozenset({"observar"}),  # relatos de observação enviados pelo público
    # Bancos e pagamentos em Portugal
    "cgd.pt": frozenset(),
    "millenniumbcp.pt": frozenset(),
    "novobanco.pt": frozenset(),
    "santander.pt": frozenset(),
    "bancobpi.pt": frozenset(),
    "creditoagricola.pt": frozenset(),
    "bancomontepio.pt": frozenset(),
    "activobank.pt": frozenset(),
    "bancoctt.pt": frozenset(),
    "mbway.pt": frozenset(),
    # Correios, transportes e telecomunicações
    "ctt.pt": frozenset(),
    "meo.pt": frozenset(),
    "nos.pt": frozenset(),
    "vodafone.pt": frozenset({"forum"}),  # fórum da comunidade (mensagens de utilizadores)
    # Ensino e comunicação social
    "istec.pt": frozenset(),
    "publico.pt": frozenset(),
    "rtp.pt": frozenset(),
    # Serviços internacionais muito usados
    "wikipedia.org": frozenset(),
    "wikimedia.org": frozenset({"commons", "upload"}),  # ficheiros enviados por utilizadores
    "google.com": frozenset({"sites", "docs", "drive", "script", "forms", "storage", "groups"}),
    "google.pt": frozenset({"sites", "docs", "drive", "script", "forms", "storage", "groups"}),
    "youtube.com": frozenset(),
    "gmail.com": frozenset(),
    "microsoft.com": frozenset({"forms"}),
    "microsoftonline.com": frozenset(),
    "office.com": frozenset({"forms", "sway"}),
    "live.com": frozenset({"onedrive"}),
    "apple.com": frozenset(),
    "amazon.com": frozenset(),
    "paypal.com": frozenset(),
    "netflix.com": frozenset(),
    "linkedin.com": frozenset(),
    "facebook.com": frozenset({"l", "lm"}),  # redirecionadores de links externos
    "instagram.com": frozenset({"l"}),       # redirecionador de links externos
    "whatsapp.com": frozenset(),
    "github.com": frozenset({"gist"}),       # código e ficheiros de utilizadores
    "stackoverflow.com": frozenset(),
    "python.org": frozenset(),
    "pypi.org": frozenset({"test"}),         # índice de teste com pacotes de utilizadores
    "mozilla.org": frozenset({"addons", "support"}),  # extensões e fórum de utilizadores
    "bbc.com": frozenset(),
    "booking.com": frozenset(),
    "spotify.com": frozenset(),
}


def dominio_registado(url: str) -> str:
    _, dominio, sufixo = split_domain(url)
    return f"{dominio}.{sufixo}" if dominio and sufixo else ""


# Algo com aspeto de domínio (ex.: "evil-login.example") no caminho ou na consulta.
_PARECE_DOMINIO = re.compile(r"(?<![a-z0-9_-])([a-z0-9-]+(?:\.[a-z0-9-]+)*)\.([a-z]{2,})(?![a-z0-9-])")
# Um endereço IPv4 no caminho ou na consulta (ex.: google.com/amp/s/192.168.1.5/login).
_PARECE_IP = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")
# Extensões de ficheiro comuns: "pagina.aspx" ou "foto.jpg" não são domínios.
_EXTENSOES = frozenset({
    "html", "htm", "shtml", "xhtml", "php", "asp", "aspx", "jsp", "cgi", "pl", "py", "do", "action",
    "pdf", "txt", "csv", "xml", "json", "rss", "atom", "js", "css", "map",
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif",
    "mp3", "mp4", "webm", "ogg", "wav", "mov",
    "zip", "gz", "tar", "rar", "7z", "exe", "msi", "dmg", "apk",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods",
    "woff", "woff2", "ttf", "eot",
})


def _tem_outro_url(url: str) -> bool:
    """Deteta um possível redirecionamento aberto: outro URL ou algo com aspeto de domínio
    dentro do caminho, consulta ou fragmento (ex.: google.com/amp/s/evil-login.example/,
    youtube.com/redirect?q=evil-login.example). Na dúvida, a lista não se aplica e decide o modelo."""
    try:
        partes = urlsplit(url.strip())
    except ValueError:
        return True
    resto = unquote(unquote(f"{partes.path}?{partes.query}#{partes.fragment}")).lower()
    if "http:" in resto or "https:" in resto or "//" in resto or _PARECE_IP.search(resto):
        return True
    return any(m.group(2) not in _EXTENSOES for m in _PARECE_DOMINIO.finditer(resto))


def dominio_confianca(url: str) -> bool:
    """True só se o URL pertence a um domínio da lista e cumpre todas as regras de segurança."""
    host = _host(url)
    if not host or _is_ip(host) or not host.isascii() or "xn--" in host:
        return False
    registado = dominio_registado(url)
    if registado not in DOMINIOS_CONFIANCA:
        return False
    subdominio, _, _ = split_domain(url)
    if set(subdominio.split(".")) & DOMINIOS_CONFIANCA[registado]:
        return False
    return not _tem_outro_url(url)
