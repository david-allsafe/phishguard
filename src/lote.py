"""TAR12 (P5) - Análise em lote (REQ07).

Lógica comum à CLI (python -m src.app --lote urls.txt --saida resultados.csv)
e à app web (upload). Recebe um ficheiro .txt ou .csv com um URL por linha e
devolve um CSV com as colunas url, label, prob, razoes, erro.

Regras:
- Ficheiro até 1 MB e até 1000 URLs; acima disso o lote é rejeitado.
- Cada URL passa por validate_url() (REQ04). Um URL inválido fica marcado na
  coluna "erro" e a análise continua com os seguintes.
- Não há acesso à rede (REQ06): só validate_url() e predict(), sobre o texto.
- Proteção contra CSV injection: uma célula que comece por =, +, -, @, tab ou
  CR é escrita com um apóstrofo antes, para o Excel/LibreOffice a mostrarem como
  texto e não a executarem como fórmula.
"""

import csv
import io

from src.predict import predict
from src.validation import validate_url

MAX_BYTES = 1024 * 1024  # 1 MB
MAX_URLS = 1000
EXTENSOES = (".txt", ".csv")
CAMPOS = ["url", "label", "prob", "razoes", "erro"]
_INICIO_PERIGOSO = ("=", "+", "-", "@", "\t", "\r")


class LoteInvalido(ValueError):
    """O ficheiro inteiro não pode ser analisado (tamanho, número de URLs, formato)."""


def ler_urls(conteudo: bytes, nome: str) -> list[str]:
    """Extrai os URLs de um ficheiro .txt ou .csv (um URL por linha).

    Linhas vazias são ignoradas. Num .csv usa-se a primeira coluna e ignora-se
    um cabeçalho "url". Lança LoteInvalido se o ficheiro não cumprir os limites.
    """
    if not nome.lower().endswith(EXTENSOES):
        raise LoteInvalido("O ficheiro tem de ser .txt ou .csv.")
    if len(conteudo) > MAX_BYTES:
        raise LoteInvalido("O ficheiro excede 1 MB.")
    try:
        texto = conteudo.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise LoteInvalido("O ficheiro tem de estar em UTF-8.") from None

    if nome.lower().endswith(".csv"):
        linhas = [linha[0] if linha else "" for linha in csv.reader(io.StringIO(texto))]
        if linhas and linhas[0].strip().lower() == "url":
            linhas = linhas[1:]
    else:
        linhas = texto.splitlines()

    urls = [linha.strip() for linha in linhas if linha.strip()]
    if not urls:
        raise LoteInvalido("O ficheiro não tem URLs.")
    if len(urls) > MAX_URLS:
        raise LoteInvalido(f"O ficheiro tem {len(urls)} URLs; o máximo é {MAX_URLS}.")
    return urls


def analisar_url(url_bruto: str) -> dict:
    """Analisa um URL. Nunca lança exceções: os problemas vão para a coluna "erro"."""
    linha = {"url": url_bruto, "label": "", "prob": "", "razoes": "", "erro": ""}
    try:
        url = validate_url(url_bruto)
    except ValueError as e:
        linha["erro"] = str(e)
        return linha
    try:
        r = predict(url)
    except Exception:
        linha["erro"] = "Não foi possível analisar o URL."
        return linha
    linha.update(label=r["label"], prob=f"{r['prob']:.4f}", razoes="; ".join(r["razoes"]))
    linha["origem"] = r.get("origem", "modelo")  # só para a interface; não vai para o CSV
    return linha


def analisar_lote(urls: list[str]) -> list[dict]:
    if len(urls) > MAX_URLS:
        raise LoteInvalido(f"O lote tem {len(urls)} URLs; o máximo é {MAX_URLS}.")
    return [analisar_url(u) for u in urls]


def neutralizar(valor) -> str:
    """Proteção contra CSV injection (OWASP): impede que a célula seja lida como fórmula."""
    texto = "" if valor is None else str(valor)
    if texto.lstrip(" ").startswith(_INICIO_PERIGOSO):
        return "'" + texto
    return texto


def gerar_csv(linhas: list[dict]) -> str:
    """Devolve o CSV (texto) com todas as células neutralizadas."""
    saida = io.StringIO()
    escritor = csv.DictWriter(saida, fieldnames=CAMPOS, quoting=csv.QUOTE_ALL, lineterminator="\n")
    escritor.writeheader()
    for linha in linhas:
        escritor.writerow({c: neutralizar(linha.get(c, "")) for c in CAMPOS})
    return saida.getvalue()


def csv_bytes(linhas: list[dict]) -> bytes:
    """CSV em UTF-8 com BOM, para o Excel mostrar bem os acentos."""
    return gerar_csv(linhas).encode("utf-8-sig")


def resumo(linhas: list[dict]) -> dict:
    return {
        "total": len(linhas),
        "phishing": sum(1 for x in linhas if x["label"] == "phishing"),
        "legitimo": sum(1 for x in linhas if x["label"] == "legitimo"),
        "erros": sum(1 for x in linhas if x["erro"]),
    }
