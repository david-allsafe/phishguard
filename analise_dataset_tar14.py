"""TAR14 | PhishGuard | Análise local do conjunto de dados original.

Executar com Python 3.11 ou superior, matplotlib e tldextract.
O programa não abre sites, não importa src/ e não carrega o modelo.
"""
import csv
import hashlib
import os
import sys
from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from statistics import mean, median
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

RAIZ = Path(__file__).resolve().parent
ENTRADA = RAIZ / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
SAIDA = RAIZ / "evidencias"
NOME = "EVD15_analise_dataset"
SHA_CADERNO = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"
# Na fonte, os rótulos têm o sentido inverso ao usado em train.py.
CLASSES = {"1": "Legítimos", "0": "Phishing"}
SINAIS = {
    "www": "Começa por `https://www.`",
    "https": "Usa HTTPS",
    "caminho": "Tem caminho, incluindo uma barra final",
    "segmento": "Tem caminho com conteúdo, como `/login`",
    "barras": "Tem apenas uma ou mais barras como caminho",
    "padrao": "Começa por `https://www.` e tem caminho vazio",
}


@dataclass
class Grupo:
    sinais: Counter = field(default_factory=Counter)
    tlds: Counter = field(default_factory=Counter)
    url: list[int] = field(default_factory=list)
    host: list[int] = field(default_factory=list)
    dominio: list[int] = field(default_factory=list)


def numero(n, casas=0):
    """Apresenta os milhares com espaços e os decimais com vírgula."""
    return f"{n:,.{casas}f}".replace(",", " ").replace(".", ",")


def pct(n, total):
    return numero(100 * n / total, 2) + " %"


def analisar(ficheiro):
    import tldextract

    # Mesma convenção da v0.1. A lista de sufixos vem com a biblioteca.
    extrair = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                    include_psl_private_domains=False)
    grupos = {k: Grupo() for k in CLASSES}
    with ficheiro.open(encoding="utf-8-sig", newline="") as f:
        leitor = csv.DictReader(f)
        if not {"URL", "label"}.issubset(leitor.fieldnames or []):
            raise ValueError("São necessárias as colunas URL e label.")
        for linha in leitor:
            rotulo = (linha["label"] or "").strip()
            url = (linha["URL"] or "").strip()
            if rotulo not in grupos or not url:
                raise ValueError(f"URL vazio ou rótulo inválido na linha {leitor.line_num}.")
            # Mantemos todas as linhas, incluindo as repetidas, para descrever a fonte.
            g = grupos[rotulo]
            partes = urlsplit(url)
            host = partes.hostname
            if not host or partes.scheme not in {"http", "https"}:
                raise ValueError(f"Endereço inválido na linha {leitor.line_num}.")
            g.url.append(len(url))
            g.host.append(len(host))
            www = url.lower().startswith("https://www.")
            caminho = bool(partes.path)
            segmento = bool(partes.path.strip("/"))
            g.sinais.update({
                "www": int(www), "https": int(partes.scheme == "https"),
                "caminho": int(caminho), "segmento": int(segmento),
                "barras": int(caminho and not segmento), "padrao": int(www and not caminho),
            })

            # Um endereço IP não tem domínio registado nem TLD.
            try:
                ip_address(host)
            except ValueError:
                pass
            else:
                g.sinais["ip"] += 1
                continue
            d = extrair(host)
            if not d.domain or not d.suffix:
                g.sinais["sem_dominio"] += 1
                continue
            g.dominio.append(len(d.domain + "." + d.suffix))
            # Exemplo: o sufixo é co.uk, mas o TLD é uk.
            g.tlds[d.suffix.split(".")[-1].lower()] += 1
    for g in grupos.values():
        if not g.url:
            raise ValueError("O CSV tem de incluir ambas as classes.")
        if len(g.url) != len(g.dominio) + g.sinais["ip"] + g.sinais["sem_dominio"]:
            raise ValueError("As contagens de domínios não coincidem.")
    return grupos


def conclusao(grupos):
    a, b = grupos["1"], grupos["0"]
    def taxa(g, nome):
        return pct(g.sinais[nome], len(g.url))
    texto = (
        f"O prefixo `https://www.` com caminho vazio surge em {taxa(a, 'padrao')} "
        f"dos URLs legítimos e em {taxa(b, 'padrao')} dos de phishing. "
        f"Um caminho com conteúdo surge em {taxa(a, 'segmento')} e "
        f"{taxa(b, 'segmento')}, respetivamente. "
    )
    if a.sinais["padrao"] == len(a.url) and b.sinais["segmento"] > 0:
        texto += (
            "Nesta amostra, todos os caminhos com conteúdo estão associados a phishing. "
            "Fora dela, uma página legítima também pode ter um caminho como `/contactos`. "
            "Assim, o modelo pode aprender uma particularidade da recolha e parecer mais "
            "eficaz num teste extraído da mesma fonte. Este risco justifica a decisão D02 "
            "de calcular as características a partir do domínio registado (ou do IP) "
            "e reservar os sinais do URL completo para a explicação. "
        )
    else:
        texto += "O padrão descrito na D02 não foi reproduzido integralmente nesta amostra. "
    return texto + (
        "A análise mostra associações. Não demonstra sobreposição entre treino e teste "
        "nem mede a capacidade de deteção. Essa avaliação exige dados independentes."
    )


def relatorio(grupos, sha, versao):
    linhas = [
        "# EVD15 · Formato dos URLs e decisão D02",
        "", "PhishGuard · TAR14 · Análise exploratória por classe", "",
        f"Ficheiro de origem: `{ENTRADA.name}`. SHA-256: `{sha}`.",
        "A assinatura coincide com a do caderno." if sha == SHA_CADERNO
        else "**Atenção** — A assinatura difere da versão do caderno. Confirmar a origem.",
        "", "## 1. Formato dos URLs", "",
        "Usaram-se as colunas URL e label do CSV original, incluindo os duplicados. "
        "As percentagens usam todos os registos da respetiva classe.", "",
        "| Indicador | Legítimos (1) | Phishing (0) |", "|---|---:|---:|",
        f"| Registos | {numero(len(grupos['1'].url))} | {numero(len(grupos['0'].url))} |",
    ]
    for k, titulo in SINAIS.items():
        celulas = [f"{numero(g.sinais[k])} ({pct(g.sinais[k], len(g.url))})"
                   for g in grupos.values()]
        linhas.append("| " + " | ".join([titulo] + celulas) + " |")
    linhas += [
        "", "O prefixo é verificado sem distinguir maiúsculas de minúsculas. "
        "O caminho é a parte que se segue ao servidor e à porta, antes de `?` ou `#`. "
        "Um caminho só de barras, como `/`, conta como caminho, mas não contém um segmento.",
        "", "## 2. Comprimento em caracteres", "",
        f"O domínio registado inclui o nome e o sufixo público, sem os subdomínios "
        f"(lista local do tldextract {versao}, sem sufixos privados). "
        "Para comparação, apresenta-se também o nome completo do servidor (host). "
        "Os IPs e os casos sem domínio registado reconhecido só entram nas medidas de URL e host.",
        "", "| Classe | Componente | Registos | Média | Mediana | Máximo |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for k, g in grupos.items():
        for titulo, valores in [("URL completo", g.url), ("Host", g.host),
                                ("Domínio registado", g.dominio)]:
            stats = "— | — | —"
            if valores:
                stats = f"{numero(mean(valores), 2)} | {numero(median(valores), 1)} | {numero(max(valores))}"
            linhas.append(f"| {CLASSES[k]} | {titulo} | {numero(len(valores))} | {stats} |")
    linhas += [
        "", f"![Formato e histogramas por classe]({NOME}.png)", "",
        "Os histogramas usam percentagens dos registos com valor em cada classe. "
        "O último intervalo agrupa todos os valores iguais ou superiores ao limite indicado. "
        "As médias e medianas usam os comprimentos exatos.",
        "", "## 3. Dez TLDs mais frequentes por classe", "",
        "O TLD é a última parte do sufixo público. Em `co.uk` conta-se `.uk`. "
        "Cada linha conta uma vez. As percentagens têm por base todos os URLs da classe.",
    ]
    for k, g in grupos.items():
        linhas += ["", f"### {CLASSES[k]}", "",
                   f"Excluídos da lista de TLDs: {numero(g.sinais['ip'])} IPs e "
                   f"{numero(g.sinais['sem_dominio'])} casos sem domínio registado reconhecido.",
                   "", "| TLD | Registos | % da classe |", "|---|---:|---:|"]
        for t, n in sorted(g.tlds.items(), key=lambda x: (-x[1], x[0]))[:10]:
            linhas.append(f"| `.{t}` | {numero(n)} | {pct(n, len(g.url))} |")
    linhas += ["", "## 4. Conclusão · D02", "", conclusao(grupos), "",
               "## Fonte", "",
               "A. Prasad e S. Chandra (2024). [PhiUSIIL Phishing URL (Website)]"
               "(https://archive.ics.uci.edu/dataset/967), UCI Machine Learning Repository. "
               "[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). "
               "Tabelas e gráficos calculados a partir dos dados originais.", ""]
    return "\n".join(linhas)


def grafico(grupos, destino):
    import matplotlib
    matplotlib.use("Agg")  # Grava o PNG sem abrir janelas.
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    tinta = "#142D43"
    cores = {"1": "#00766F", "0": "#A33F74"}
    fig = plt.figure(figsize=(12.4, 9.3), facecolor="white")
    fig.text(.06, .95, "PHISHGUARD     /     TAR14     /     EVD15",
             color="#44637A", weight="bold", fontsize=10)
    fig.text(.06, .895, "Como varia o formato do URL entre classes?",
             color=tinta, fontsize=22, weight="bold")
    fig.legend(handles=[Patch(color=cores[k], label=f"{CLASSES[k]}   ·   {numero(len(g.url))}")
                        for k, g in grupos.items()],
               loc="upper left", bbox_to_anchor=(.05, .875), ncol=2, frameon=False, fontsize=11)

    # Todos os indicadores usam a mesma escala, de 0 a 100 %.
    ax = fig.add_axes([.29, .515, .64, .278])
    campos = ["www", "https", "caminho", "segmento"]
    ax.set_yticks(range(4), ["Prefixo https://www.", "Uso de HTTPS",
                            "Caminho, incluindo /", "Caminho com conteúdo"])
    ax.invert_yaxis()
    for k, desvio in [("1", -.17), ("0", .17)]:
        g = grupos[k]
        for i, campo in enumerate(campos):
            v = 100 * g.sinais[campo] / len(g.url)
            ax.barh(i + desvio, v, height=.26, color=cores[k])
            ax.text(v + 1.4, i + desvio, numero(v, 2) + " %",
                    va="center", color=cores[k], fontsize=10, weight="bold")
    ax.set_xlim(0, 115)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.grid(axis="x", color="#E4EAF0")
    fig.text(.06, .426, "Distribuição do comprimento", color=tinta, fontsize=16, weight="bold")
    fig.text(.06, .392, "Percentagem por classe em cada intervalo de caracteres", fontsize=11, color="#44637A")

    # Histogramas com os mesmos intervalos nas duas classes.
    # A última coluna reúne a cauda, para não perder URLs muito longos.
    for x, campo, nome, passo in [(.09, "url", "URL completo", 5),
                                   (.565, "dominio", "Domínio registado", 2)]:
        painel = fig.add_axes([x, .14, .374, .195])
        painel.set_title(nome, loc="left", fontsize=12, color=tinta, weight="bold")
        for k, desvio in [("1", -.215), ("0", .215)]:
            valores = getattr(grupos[k], campo)
            if not valores:
                continue
            contagens = Counter(min(v // passo, 20) for v in valores)
            painel.bar([i + desvio for i in range(21)],
                       [100 * contagens[i] / len(valores) for i in range(21)],
                       width=.41, color=cores[k])
        painel.set_xlim(-.9, 21)
        painel.set_xticks([0, 5, 10, 15, 20],
                          [f"{i*passo}–{(i+1)*passo-1}" for i in (0, 5, 10, 15)]
                          + [f"{20*passo}+"])
        painel.grid(axis="y", color="#E4EAF0")
        painel.set_ylabel("%", color=tinta, rotation=0, labelpad=12)
    for painel in fig.axes:
        painel.set_axisbelow(True)
        painel.spines[["top", "right", "left"]].set_visible(False)
        painel.spines["bottom"].set_color("#C1CFDA")
        painel.tick_params(length=0, pad=6, labelcolor=tinta)
    fig.text(.06, .066, "100+ e 40+ incluem o limite e todos os valores superiores. Os IPs ficam fora do histograma do domínio.",
             fontsize=10, color="#44637A")
    fig.text(.06, .035, "Fonte: PhiUSIIL · Prasad e Chandra (2024) · UCI · CC BY 4.0",
             fontsize=10, color="#44637A")
    fig.savefig(destino, dpi=170)
    plt.close(fig)


def main():
    if not ENTRADA.is_file():
        raise FileNotFoundError(f"Falta o CSV original em {ENTRADA}. Coloca o programa na raiz do projeto.")
    import tldextract
    print("A analisar o ficheiro original, sem abrir os endereços...", flush=True)
    with ENTRADA.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    grupos = analisar(ENTRADA)
    if sha != SHA_CADERNO:
        print("AVISO: o SHA-256 difere do caderno. Confirma a versão do CSV.")
    SAIDA.mkdir(exist_ok=True)
    # As duas evidências são geradas primeiro numa pasta temporária dentro de evidencias/.
    # Ao repetir o programa, só os dois ficheiros EVD15 são substituídos.
    with TemporaryDirectory(dir=SAIDA) as temp:
        pasta = Path(temp)
        os.environ["MPLCONFIGDIR"] = temp
        grafico(grupos, pasta / (NOME + ".png"))
        (pasta / (NOME + ".md")).write_text(
            relatorio(grupos, sha, tldextract.__version__), encoding="utf-8", newline="\n")
        for ext in (".md", ".png"):
            (pasta / (NOME + ext)).replace(SAIDA / (NOME + ext))
    for k, g in grupos.items():
        print(f"{CLASSES[k]}: {numero(len(g.url))} registos")
    print(f"TAR14 concluída. Consulta evidencias/{NOME}.md e evidencias/{NOME}.png.")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    try:
        main()
    except ImportError as erro:
        sys.exit(f"Falta uma dependência ({erro}). Instala matplotlib e tldextract==5.1.3 no ambiente do projeto.")
    except (OSError, ValueError, csv.Error) as erro:
        sys.exit(f"Não foi possível concluir a TAR14. {erro}")
