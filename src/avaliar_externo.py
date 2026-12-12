"""TAR11 (P5) - Avaliação externa e testes adversariais (REQ02, REQ06).

Mede se o modelo funciona fora do PhiUSIIL: corre predict() sobre um conjunto
externo (data/externo/) e calcula precisão, recall, F1 e a matriz de confusão.
Se o CSV do PhiUSIIL estiver em data/, separa os domínios que já existem no
dataset dos domínios novos e mostra as métricas de cada grupo.
No fim lista os falsos negativos com o padrão que explica cada falha.

Uso:
    python -m src.avaliar_externo [--pasta data/externo] [--saida evidencias]

Formato dos ficheiros em --pasta (um URL por linha):
    legitimos*.txt   -> classe 0 (legítimo)
    *.txt restantes  -> classe 1 (phishing)
    "# ..."          -> comentário
    "## nome"        -> categoria das linhas seguintes

Segurança (REQ06): os URLs nunca são abertos nem resolvidos. Só passam por
validate_url() e predict(), que trabalham sobre o texto. Nas evidências os URLs
aparecem "desarmados" (hxxp, [.]) para não serem clicáveis.
"""

import argparse
import hashlib
import json
from datetime import date
from pathlib import Path

from src.features import split_domain, url_signals
from src.predict import load_bundle, predict
from src.validation import validate_url

ROOT = Path(__file__).resolve().parent.parent
PASTA_PADRAO = ROOT / "data" / "externo"
SAIDA_PADRAO = ROOT / "evidencias"
PHIUSIIL_PADRAO = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"

# Plataformas onde qualquer pessoa cria um subdomínio. O modelo só vê o domínio
# registado (ex.: "blogspot"), por isso todas estas páginas parecem iguais ao site oficial.
PLATAFORMAS = {
    "blogspot", "pages", "vercel", "netlify", "workers", "gitbook", "weebly", "square",
    "godaddysites", "wasmer", "craftum", "amazonaws", "github", "firebaseapp", "web",
    "glitch", "wixsite", "000webhostapp", "herokuapp", "googleusercontent",
}
ENCURTADORES = {"bit", "tinyurl", "t", "is", "cutt", "rb", "ow", "buff", "shorturl", "tiny"}
MARCAS = {
    "paypal", "google", "microsoft", "microsoftonline", "apple", "appleid", "amazon",
    "facebook", "instagram", "netflix", "linkedin", "whatsapp", "cgd", "millenniumbcp",
    "novobanco", "ctt", "mbway", "portaldasfinancas", "roblox", "trezor", "ledger", "dpd",
}


# --- Leitura do conjunto ---------------------------------------------------------------

def ler_ficheiro(caminho: Path, classe: int) -> list[dict]:
    """Lê um ficheiro de URLs e devolve [{"url", "classe", "categoria", "origem"}]."""
    amostras = []
    categoria = caminho.stem
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        linha = linha.strip()
        if not linha:
            continue
        if linha.startswith("##"):
            categoria = linha.lstrip("#").strip() or caminho.stem
            continue
        if linha.startswith("#"):
            continue
        amostras.append({"url": linha, "classe": classe, "categoria": categoria, "origem": caminho.name})
    return amostras


def carregar_conjunto(pasta: Path) -> list[dict]:
    """Lê todos os .txt da pasta. Os ficheiros legitimos*.txt são classe 0; os outros, classe 1."""
    ficheiros = sorted(pasta.glob("*.txt"))
    if not ficheiros:
        raise FileNotFoundError(f"Não há ficheiros .txt em {pasta}. Ver data/externo/fontes.md.")
    amostras = []
    for f in ficheiros:
        classe = 0 if f.stem.lower().startswith("legitimo") else 1
        amostras.extend(ler_ficheiro(f, classe))
    return amostras


# --- Métricas ----------------------------------------------------------------------------

def calcular_metricas(y_true: list[int], y_pred: list[int]) -> dict:
    """Precisão, recall, F1 e matriz de confusão, com phishing (1) como classe positiva."""
    vp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    vn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    precisao = vp / (vp + fp) if vp + fp else 0.0
    recall = vp / (vp + fn) if vp + fn else 0.0
    f1 = 2 * precisao * recall / (precisao + recall) if precisao + recall else 0.0
    exatidao = (vp + vn) / len(y_true) if y_true else 0.0
    return {
        "n": len(y_true),
        "precisao": round(precisao, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "exatidao": round(exatidao, 4),
        # Linhas = classe real, colunas = previsão, ordem [legítimo, phishing].
        "matriz_confusao": [[vn, fp], [fn, vp]],
    }


# --- Análise dos falsos negativos ----------------------------------------------------------

def padrao_falha(url: str, categoria: str) -> str:
    """Explica, em linguagem simples, porque é que o modelo não apanhou este phishing."""
    sub, dominio, sufixo = split_domain(url)
    s = url_signals(url)
    sub_partes = set(sub.lower().replace("-", ".").split("."))
    if dominio in ENCURTADORES or categoria == "encurtadores":
        return "Encurtador: o destino real está escondido e o modelo não pode abrir o URL (REQ06)."
    if s["has_at"]:
        return "'@' no URL: a marca está antes do '@'; o modelo só vê o domínio depois dele."
    if dominio in PLATAFORMAS:
        return "Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial."
    if dominio in MARCAS:
        return "Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca."
    if sub_partes & MARCAS:
        return "Subdomínio enganador: a marca está no subdomínio, que o modelo não vê."
    if not (sub + dominio).isascii():
        return "IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais."
    if url.lower().split("//", 1)[-1].startswith("xn--") or ".xn--" in url.lower() or categoria == "punycode":
        return "Punycode/IDN: o domínio parece uma marca quando mostrado, mas para o modelo é texto sem sinais."
    if categoria == "homoglifos":
        return "Homóglifo: o domínio parece normal (sem hífens, dígitos ou TLD abusado)."
    if not s["tld_abused"] and "-" not in dominio and not any(c.isdigit() for c in dominio):
        return "Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum."
    return "Outro: sinais de risco fracos no domínio registado."


def metricas_phiusiil(caminho: Path) -> dict | None:
    """Métricas do mesmo modelo no teste do PhiUSIIL (EVD03), para comparar com o externo."""
    try:
        dados = json.loads(caminho.read_text(encoding="utf-8"))
        nome = dados["modelo_escolhido"]
        t = dados["teste"][nome]
    except (OSError, KeyError, ValueError):
        return None
    return {
        "fonte": caminho.name,
        "n": t["tn"] + t["fp"] + t["fn"] + t["tp"],
        "precisao": t["precision"],
        "recall": t["recall"],
        "f1": t["f1"],
    }


def dominio_registado(url: str) -> str:
    """Domínio registado, igual ao que o train.py usa para agrupar o PhiUSIIL (ex.: "blogspot.com")."""
    return ".".join(p for p in split_domain(url)[1:] if p)


def dominios_phiusiil(caminho: Path) -> dict[str, set[str]]:
    """Domínios registados do PhiUSIIL e as classes com que aparecem ("phishing"/"legitimo").
    No CSV, label 1 = legítimo e 0 = phishing (ver README)."""
    import pandas as pd

    df = pd.read_csv(caminho, usecols=["URL", "label"], encoding="utf-8-sig").dropna()
    dominios: dict[str, set[str]] = {}
    for url, label in zip(df["URL"], df["label"]):
        dominios.setdefault(dominio_registado(url), set()).add("legitimo" if int(label) == 1 else "phishing")
    return dominios


def sobreposicao(rel: dict, dominios: dict[str, set[str]]) -> dict:
    """Separa os URLs cujo domínio registado já existe no PhiUSIIL dos que são novos
    e calcula as métricas em cada grupo (pedido da revisão do PR #31)."""
    dentro = [r for r in rel["resultados"] if r["dominio"] in dominios]
    fora = [r for r in rel["resultados"] if r["dominio"] not in dominios]
    lista: dict[tuple, dict] = {}
    for r in dentro:
        chave = (r["dominio"], r["classe"])
        item = lista.setdefault(chave, {
            "dominio": r["dominio"],
            "classe_externa": "phishing" if r["classe"] == 1 else "legitimo",
            "classes_phiusiil": sorted(dominios[r["dominio"]]),
            "n": 0, "detetados": 0,
        })
        item["n"] += 1
        item["detetados"] += r["pred"]
    return {
        "dominios_phiusiil": len(dominios),
        "no_phiusiil": calcular_metricas([r["classe"] for r in dentro], [r["pred"] for r in dentro]),
        "fora_do_phiusiil": calcular_metricas([r["classe"] for r in fora], [r["pred"] for r in fora]),
        "dominios_repetidos": sorted(lista.values(), key=lambda x: (-x["n"], x["dominio"])),
    }


def sha256_ficheiro(caminho: Path) -> str:
    """Impressão digital do ficheiro de entrada: prova qual foi o conjunto usado.

    Os fins de linha são normalizados para LF antes do cálculo: o Git no Windows pode
    escrever os ficheiros com CRLF, e o mesmo conjunto tem de dar o mesmo SHA-256 em
    qualquer computador (TAR19)."""
    return hashlib.sha256(caminho.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def desarmar(url: str) -> str:
    """Torna o URL não clicável para as evidências (hxxp, [.])."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


# --- Avaliação ---------------------------------------------------------------------------

def avaliar(amostras: list[dict], prever=None) -> dict:
    """Corre validate_url() + predict() em cada amostra e calcula as métricas.

    prever: função com a assinatura de predict(url, usar_lista=True). Por omissão é o predict()
    do modelo publicado; a TAR19 passa a v0.1 reconstruída para comparar as duas versões."""
    prever = prever or predict
    resultados, erros = [], []
    for a in amostras:
        try:
            url = validate_url(a["url"])
        except ValueError as e:
            erros.append({**a, "erro": str(e)})
            continue
        try:
            app = prever(url)  # o que a aplicação mostra: modelo + lista de domínios de confiança
            origem = app.get("origem", "modelo")
            # Para avaliar o modelo sozinho, a lista é desligada nos domínios em que decidiu.
            r = app if origem == "modelo" else prever(url, usar_lista=False)
        except Exception as e:  # um URL com problema não pode parar a avaliação toda
            erros.append({**a, "erro": f"predict(): {type(e).__name__}: {e}"})
            continue
        resultados.append({
            **a, "dominio": dominio_registado(url),
            "pred": 1 if r["label"] == "phishing" else 0,          # só modelo
            "pred_lista": 1 if app["label"] == "phishing" else 0,  # modelo + lista
            "origem": origem,
            "prob": round(r["prob"], 4), "razoes": r["razoes"],
        })

    y_true = [r["classe"] for r in resultados]
    y_pred = [r["pred"] for r in resultados]
    geral = calcular_metricas(y_true, y_pred)
    com_lista = calcular_metricas(y_true, [r["pred_lista"] for r in resultados])
    com_lista["decididos_pela_lista"] = sum(r["origem"] == "lista_confianca" for r in resultados)

    por_categoria = {}
    for cat in sorted({r["categoria"] for r in resultados}):
        sub = [r for r in resultados if r["categoria"] == cat]
        certos = sum(r["pred"] == r["classe"] for r in sub)
        por_categoria[cat] = {
            "classe": sub[0]["classe"],
            "n": len(sub),
            "acertos": certos,
            "taxa_acerto": round(certos / len(sub), 4),
        }

    falsos_negativos = [
        {**r, "padrao": padrao_falha(r["url"], r["categoria"])}
        for r in resultados if r["classe"] == 1 and r["pred"] == 0
    ]
    falsos_positivos = [r for r in resultados if r["classe"] == 0 and r["pred"] == 1]

    padroes = {}
    for fn in falsos_negativos:
        padroes[fn["padrao"]] = padroes.get(fn["padrao"], 0) + 1

    return {
        "metricas": geral,  # só modelo (o resto da análise também é só do modelo)
        "metricas_com_lista": com_lista,  # o que a aplicação devolve (modelo + lista)
        "por_categoria": por_categoria,
        "falsos_negativos": falsos_negativos,
        "falsos_positivos": falsos_positivos,
        "padroes_fn": dict(sorted(padroes.items(), key=lambda kv: -kv[1])),
        "invalidos": erros,
        "resultados": resultados,
    }


# --- Evidências (EVD05) ----------------------------------------------------------------------

def escrever_evidencias(rel: dict, saida: Path, info: dict) -> list[Path]:
    saida.mkdir(parents=True, exist_ok=True)
    m = rel["metricas"]

    dados_json = {
        **{k: v for k, v in info.items() if k != "sobreposicao"},
        "metricas": m,
        "metricas_com_lista": rel.get("metricas_com_lista"),
        "por_categoria": rel["por_categoria"],
        "padroes_fn": rel["padroes_fn"],
        "falsos_negativos": [
            {"url": desarmar(f["url"]), "categoria": f["categoria"], "prob": f["prob"], "padrao": f["padrao"]}
            for f in rel["falsos_negativos"]
        ],
        "falsos_positivos": [
            {"url": desarmar(f["url"]), "categoria": f["categoria"], "prob": f["prob"]}
            for f in rel["falsos_positivos"]
        ],
        "invalidos": [{"url": desarmar(e["url"]), "erro": e["erro"]} for e in rel["invalidos"]],
    }
    sob = info.get("sobreposicao")
    if sob:
        dados_json["sobreposicao_phiusiil"] = {
            **{k: v for k, v in sob.items() if k != "dominios_repetidos"},
            "dominios_repetidos": [{**d, "dominio": desarmar(d["dominio"])} for d in sob["dominios_repetidos"]],
        }
    p_json = saida / "EVD05_avaliacao_externa.json"
    p_json.write_text(json.dumps(dados_json, ensure_ascii=False, indent=2), encoding="utf-8")

    (vn, fp), (fn, vp) = m["matriz_confusao"]
    linhas = [
        "# EVD05 - Avaliação externa e testes adversariais (TAR11)",
        "",
        f"Data: {info['data']}. Modelo: {info['modelo']} (limiar {info['limiar']}). "
        f"{m['n']} URLs válidos do conjunto externo; {len(rel['invalidos'])} inválidos. "
        "URLs em texto desarmado: não abrir (REQ06).",
        "",
        "## Métricas (phishing = classe positiva)",
        "",
        "| Decisão | Precisão | Recall | F1 | Exatidão | VN | FP | FN | VP |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    lista = rel.get("metricas_com_lista")
    for nome, g in (("Só modelo", m), ("Modelo + lista de domínios de confiança (o que a app mostra)", lista)):
        if g:
            (gvn, gfp), (gfn, gvp) = g["matriz_confusao"]
            linhas.append(f"| {nome} | {g['precisao']:.1%} | {g['recall']:.1%} | {g['f1']:.1%} | {g['exatidao']:.1%} "
                          f"| {gvn} | {gfp} | {gfn} | {gvp} |")
    linhas.append("")
    if lista:
        linhas += [
            f"Com a lista ligada, {lista['decididos_pela_lista']} URLs são decididos pela lista e não pelo modelo "
            "(campo `origem` do `predict()`). O resto desta evidência (comparação, sobreposição, matriz, "
            "categorias e falsos negativos) é só do modelo.",
            "",
        ]
    ref = info.get("phiusiil")
    if ref:
        linhas += [
            "## Comparação com o teste do PhiUSIIL (mesmo modelo)",
            "",
            "| Conjunto | n | Precisão | Recall | F1 |",
            "|---|---|---|---|---|",
            f"| Teste PhiUSIIL ({ref['fonte']}) | {ref['n']} | {ref['precisao']:.1%} | {ref['recall']:.1%} | {ref['f1']:.1%} |",
            f"| Externo (TAR11) | {m['n']} | {m['precisao']:.1%} | {m['recall']:.1%} | {m['f1']:.1%} |",
            "",
            "A precisão externa não é comparável diretamente: o conjunto externo tem mais phishing "
            "do que legítimos e os legítimos são sites muito conhecidos.",
            "",
        ]
    if sob:
        dentro, fora = sob["no_phiusiil"], sob["fora_do_phiusiil"]
        linhas += [
            "## Sobreposição com o PhiUSIIL",
            "",
            f"Comparação pelo domínio registado (o que o modelo vê) com os {sob['dominios_phiusiil']} domínios "
            "do CSV completo do PhiUSIIL (treino, validação e teste).",
            "",
            "| Grupo | n | Phishing | Legítimos | Precisão | Recall | F1 |",
            "|---|---|---|---|---|---|---|",
        ]
        for nome, g in (("Todos", m), ("Domínio já existe no PhiUSIIL", dentro), ("Domínio novo (fora do PhiUSIIL)", fora)):
            (gvn, gfp), (gfn, gvp) = g["matriz_confusao"]
            linhas.append(f"| {nome} | {g['n']} | {gfn + gvp} | {gvn + gfp} | {g['precisao']:.1%} | {g['recall']:.1%} | {g['f1']:.1%} |")
        linhas += ["", "Domínios do conjunto externo que já existem no PhiUSIIL:", "",
                   "| Domínio | Classe no conjunto externo | Classe(s) no PhiUSIIL | URLs | Detetados como phishing |",
                   "|---|---|---|---|---|"]
        for d in sob["dominios_repetidos"]:
            linhas.append(f"| `{desarmar(d['dominio'])}` | {d['classe_externa']} | {', '.join(d['classes_phiusiil'])} "
                          f"| {d['n']} | {d['detetados']} |")
        linhas.append("")
    linhas += [
        "## Matriz de confusão",
        "",
        "| Real \\ Previsto | Legítimo | Phishing |",
        "|---|---|---|",
        f"| **Legítimo** | {vn} (VN) | {fp} (FP) |",
        f"| **Phishing** | {fn} (FN) | {vp} (VP) |",
        "",
        "## Resultado por categoria",
        "",
        "| Categoria | Classe real | n | Acertos | Taxa de acerto |",
        "|---|---|---|---|---|",
    ]
    for cat, c in rel["por_categoria"].items():
        classe = "phishing" if c["classe"] == 1 else "legítimo"
        linhas.append(f"| {cat} | {classe} | {c['n']} | {c['acertos']} | {c['taxa_acerto']:.0%} |")

    linhas += ["", "## Padrões dos falsos negativos", "", "| Padrão | n |", "|---|---|"]
    for padrao, n in rel["padroes_fn"].items():
        linhas.append(f"| {padrao} | {n} |")

    linhas += ["", "## Falsos negativos", "", "| # | URL (desarmado) | Categoria | Prob. phishing | Padrão |", "|---|---|---|---|---|"]
    for i, f in enumerate(rel["falsos_negativos"], 1):
        linhas.append(f"| {i} | `{desarmar(f['url'])}` | {f['categoria']} | {f['prob']:.3f} | {f['padrao']} |")

    if info.get("ficheiros"):
        linhas += ["", "## Ficheiros de entrada (ver data/externo/fontes.md)", "", "| Ficheiro | SHA-256 |", "|---|---|"]
        for nome, h in info["ficheiros"].items():
            linhas.append(f"| `{nome}` | `{h}` |")

    if rel["falsos_positivos"]:
        linhas += ["", "## Falsos positivos", "", "| # | URL (desarmado) | Prob. phishing |", "|---|---|---|"]
        for i, f in enumerate(rel["falsos_positivos"], 1):
            linhas.append(f"| {i} | `{desarmar(f['url'])}` | {f['prob']:.3f} |")

    p_md = saida / "EVD05_avaliacao_externa.md"
    p_md.write_text("\n".join(linhas) + "\n", encoding="utf-8")

    p_png = saida / "EVD05_matriz_confusao.png"
    _grafico_matriz(m["matriz_confusao"], p_png, f"Avaliação externa (n={m['n']})")
    return [p_json, p_md, p_png]


def _grafico_matriz(matriz, caminho: Path, titulo: str) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(4.5, 4))
    ax.imshow(matriz, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(matriz[i][j]), ha="center", va="center", fontsize=14)
    ax.set_xticks([0, 1], ["Legítimo", "Phishing"])
    ax.set_yticks([0, 1], ["Legítimo", "Phishing"])
    ax.set_xlabel("Previsto")
    ax.set_ylabel("Real")
    ax.set_title(titulo)
    fig.tight_layout()
    fig.savefig(caminho, dpi=120)
    plt.close(fig)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.avaliar_externo",
        description="Avaliação do modelo num conjunto externo (TAR11). Não abre os URLs.",
    )
    parser.add_argument("--pasta", type=Path, default=PASTA_PADRAO, help="pasta com os ficheiros .txt")
    parser.add_argument("--saida", type=Path, default=SAIDA_PADRAO, help="pasta onde escrever a EVD05")
    parser.add_argument("--phiusiil", type=Path, default=PHIUSIIL_PADRAO,
                        help="CSV do PhiUSIIL, para ver que domínios já existem no dataset (opcional)")
    args = parser.parse_args(argv)

    amostras = carregar_conjunto(args.pasta)
    bundle = load_bundle()
    rel = avaliar(amostras)
    sob = None
    if args.phiusiil.exists():
        sob = sobreposicao(rel, dominios_phiusiil(args.phiusiil))
    else:
        print(f"Aviso: {args.phiusiil} não existe; a sobreposição com o PhiUSIIL não foi verificada.")
    info = {
        "sobreposicao": sob,
        "data": date.today().isoformat(),
        "modelo": bundle.get("model_name", "?"),
        "limiar": round(float(bundle.get("threshold", 0.5)), 4),
        "ficheiros": {f.name: sha256_ficheiro(f) for f in sorted(args.pasta.glob("*.txt"))},
        "phiusiil": metricas_phiusiil(SAIDA_PADRAO / "EVD03_resultados_treino.json"),
    }
    ficheiros = escrever_evidencias(rel, args.saida, info)

    m = rel["metricas"]
    print(f"URLs avaliados: {m['n']} (inválidos: {len(rel['invalidos'])})")
    print(f"Precisão: {m['precisao']:.1%}  Recall: {m['recall']:.1%}  F1: {m['f1']:.1%}")
    print(f"Matriz de confusão [[VN, FP], [FN, VP]]: {m['matriz_confusao']}")
    lista = rel["metricas_com_lista"]
    print(f"Modelo + lista ({lista['decididos_pela_lista']} decididos pela lista): Precisão {lista['precisao']:.1%}  "
          f"Recall {lista['recall']:.1%}  F1 {lista['f1']:.1%}")
    if sob:
        f = sob["fora_do_phiusiil"]
        print(f"Só domínios fora do PhiUSIIL (n={f['n']}): Precisão {f['precisao']:.1%}  Recall {f['recall']:.1%}  F1 {f['f1']:.1%}")
    print("Por categoria:")
    for cat, c in rel["por_categoria"].items():
        print(f"  {cat:<26} {c['acertos']}/{c['n']} ({c['taxa_acerto']:.0%})")
    print("Evidências:", ", ".join(str(f.relative_to(ROOT)) if f.is_relative_to(ROOT) else str(f) for f in ficheiros))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
