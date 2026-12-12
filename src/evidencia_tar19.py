"""TAR19 (P5) - EVD22: avaliação externa da v1.0 e comparação com a v0.1 (REQ02, REQ06).

É o TST09 repetido na v1.0, com o mesmo método da TAR11 (src/avaliar_externo.py):
  A. o mesmo conjunto da EVD05 (legitimos.txt, adversariais.txt e o feed OpenPhish de 2026-12-09);
  B. um feed OpenPhish novo (data/externo/phishing_openphish_<data>.txt), com os mesmos legítimos.

Os dois modelos veem exatamente os mesmos URLs:
  - v1.0: o modelo publicado, pelo predict() (com verificação do SHA-256);
  - v0.1: reconstruída com as 11 colunas, a mesma divisão, profundidade e limiar do EVD03 da v0.1.
    Tem de reproduzir o EVD03 da v0.1 no teste do PhiUSIIL e a EVD05 no conjunto A.

Para cada conjunto e modelo: métricas "só modelo" e "modelo + lista", métricas só com os domínios
fora do PhiUSIIL e o critério da D05 (recall >= 90% com precisão >= 50%), e o resultado por categoria.

Os URLs nunca são abertos nem resolvidos (REQ06): durante a execução a rede está bloqueada e nas
evidências os URLs aparecem desativados (hxxp, [.]).

Executar: python -m src.evidencia_tar19 [--feed-novo data/externo/phishing_openphish_AAAA-MM-DD.txt]
Escreve: evidencias/EVD22_avaliacao_externa_v1.0.md e .json
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import sklearn

from src.avaliar_externo import (
    ENCURTADORES, avaliar, calcular_metricas, desarmar, dominio_registado, dominios_phiusiil,
    ler_ficheiro, sha256_ficheiro,
)
from src.dominios_confianca import PROB_CONFIANCA, dominio_confianca
from src.evidencia_tar17 import arvore, dividir, sem_rede
from src.features import (
    FEATURE_NAMES, FEATURE_NAMES_V01, HOSTING_PLATFORMS, extract_features, extract_features_v01,
)
from src.predict import HASH_PATH, MODEL_PATH, _sha256, load_bundle, predict
from src.validation import validate_url
from src.train import D05_PRECISAO, D05_RECALL, DEFAULT_DATA, EVID, load_dataset, metrics

ROOT = Path(__file__).resolve().parent.parent
EXTERNO = ROOT / "data" / "externo"
LEGITIMOS = EXTERNO / "legitimos.txt"
ADVERSARIAIS = EXTERNO / "adversariais.txt"
FEED_EVD05 = EXTERNO / "phishing_openphish.txt"
V01_JSON = EVID / "EVD03_resultados_treino_v0.1.json"
EVD05_JSON = EVID / "EVD05_avaliacao_externa.json"
SAIDA_MD = EVID / "EVD22_avaliacao_externa_v1.0.md"
SAIDA_JSON = EVID / "EVD22_avaliacao_externa_v1.0.json"
MODELOS = ("v0.1", "v1.0")


# --- Modelos -----------------------------------------------------------------------------------

def reconstruir_v01(data: Path):
    """Treina outra vez a v0.1 e confirma que dá o EVD03 da v0.1 no teste do PhiUSIIL."""
    v01 = json.loads(V01_JSON.read_text(encoding="utf-8"))
    X11, y, _ = load_dataset(data, legacy=True)
    X_tr, y_tr, _, _, X_te, y_te = dividir(X11, y)
    modelo = arvore(v01["arvore_profundidade_escolhida"]).fit(X_tr, y_tr)
    limiar = v01["limiar_escolhido_validacao"]["arvore_decisao"]
    teste = metrics(modelo, X_te, y_te, limiar)
    assert teste == v01["teste"]["arvore_decisao"], "A v0.1 reconstruída não reproduz o EVD03 da v0.1."
    return modelo, limiar, teste


def preditor_v01(modelo, limiar: float):
    """Devolve uma função com a assinatura de predict(url, usar_lista=True), mas com a v0.1."""
    def prever(url: str, usar_lista: bool = True) -> dict:
        if usar_lista and dominio_confianca(url):
            prob, origem = PROB_CONFIANCA, "lista_confianca"
        else:
            X = pd.DataFrame([extract_features_v01(url)], columns=FEATURE_NAMES_V01)
            prob, origem = float(modelo.predict_proba(X)[0][1]), "modelo"
        return {"label": "phishing" if prob >= limiar else "legitimo", "prob": prob, "razoes": [], "origem": origem}
    return prever


# --- Análise -----------------------------------------------------------------------------------

def grupo(r: dict) -> str:
    """Categoria da EVD05; o phishing dos feeds é separado em plataformas, encurtadores e outros."""
    if not r["categoria"].startswith("feed"):
        return r["categoria"]
    nome = r["dominio"].split(".")[0]
    if r["dominio"] in HOSTING_PLATFORMS:
        return "feed: plataforma de alojamento"
    if nome in ENCURTADORES:
        return "feed: encurtador"
    return "feed: domínio próprio"


def criterio_d05(m: dict) -> dict:
    return {"recall": m["recall"], "precisao": m["precisao"],
            "cumpre": bool(m["recall"] >= D05_RECALL and m["precisao"] >= D05_PRECISAO)}


def resumir(rel: dict, phiusiil: dict | None) -> dict:
    """Métricas só modelo / modelo + lista, todos e só fora do PhiUSIIL, e acertos por grupo."""
    res = rel["resultados"]
    fora = [r for r in res if phiusiil is not None and r["dominio"] not in phiusiil]

    def met(linhas, chave):
        return calcular_metricas([r["classe"] for r in linhas], [r[chave] for r in linhas])

    out = {
        "so_modelo": rel["metricas"],
        "modelo_lista": rel["metricas_com_lista"],
        "invalidos": len(rel["invalidos"]),
        "grupos": {},
    }
    if phiusiil is not None:
        out["fora_phiusiil_so_modelo"] = met(fora, "pred")
        out["fora_phiusiil_modelo_lista"] = met(fora, "pred_lista")
        out["d05_fora_phiusiil"] = {
            "so_modelo": criterio_d05(out["fora_phiusiil_so_modelo"]),
            "modelo_lista": criterio_d05(out["fora_phiusiil_modelo_lista"]),
        }
    for r in res:
        g = out["grupos"].setdefault(grupo(r), {"classe": r["classe"], "n": 0, "acertos": 0})
        g["n"] += 1
        g["acertos"] += int(r["pred"] == r["classe"])
    return out


def plataformas(rels: dict) -> list[dict]:
    """Por plataforma de alojamento: quantos URLs e quantos detetados em cada versão (só modelo)."""
    linhas: dict[str, dict] = {}
    for versao, rel in rels.items():
        for r in rel["resultados"]:
            if r["dominio"] in HOSTING_PLATFORMS:
                d = linhas.setdefault(r["dominio"], {"dominio": r["dominio"], "n": 0, "v0.1": 0, "v1.0": 0})
                d[versao] += r["pred"]
                if versao == "v1.0":
                    d["n"] += 1
                    d["prob_v1.0"] = r["prob"]
    return sorted(linhas.values(), key=lambda d: (-d["n"], d["dominio"]))


def mudancas(rels: dict) -> dict:
    """URLs em que a v0.1 e a v1.0 decidem de forma diferente (só modelo)."""
    v01 = {r["url"]: r for r in rels["v0.1"]["resultados"]}
    ganhos, perdas = [], []
    for r in rels["v1.0"]["resultados"]:
        antes = v01.get(r["url"])
        if antes is None or antes["pred"] == r["pred"]:
            continue
        item = {"url": desarmar(r["url"]), "classe": r["classe"], "grupo": grupo(r),
                "prob_v0.1": antes["prob"], "prob_v1.0": r["prob"]}
        (ganhos if r["pred"] == r["classe"] else perdas).append(item)
    return {"ganhos": ganhos, "perdas": perdas}


def efeito_limiar(amostras: list[dict], bundle: dict, limiar_v01: float) -> dict:
    """A v1.0 (só modelo) com o seu limiar e com o limiar da v0.1, e as folhas da árvore que ficam
    entre os dois: mostra se a subida do recall vem do modelo ou só do limiar mais baixo."""
    validas = []
    for a in amostras:
        try:
            validas.append({**a, "url": validate_url(a["url"])})
        except ValueError:
            continue
    X = pd.DataFrame([extract_features(a["url"]) for a in validas], columns=FEATURE_NAMES)
    modelo, limiar = bundle["model"], float(bundle["threshold"])
    prob = modelo.predict_proba(X)[:, 1]
    folhas = modelo.apply(X) if hasattr(modelo, "apply") else [None] * len(validas)

    def contar(t):
        vp = sum(1 for a, p in zip(validas, prob) if a["classe"] == 1 and p >= t)
        fp = sum(1 for a, p in zip(validas, prob) if a["classe"] == 0 and p >= t)
        return {"limiar": round(t, 4), "vp": vp, "fp": fp, "phishing": sum(a["classe"] for a in validas)}

    entre: dict = {}
    for a, p, f in zip(validas, prob, folhas):
        if limiar <= p < limiar_v01:
            e = entre.setdefault(int(f) if f is not None else -1,
                                 {"folha": int(f) if f is not None else None, "prob": round(float(p), 3),
                                  "phishing": 0, "legitimos": 0, "dominios": set()})
            e["phishing" if a["classe"] == 1 else "legitimos"] += 1
            e["dominios"].add(desarmar(dominio_registado(a["url"])))
    folhas_entre = [{**e, "dominios": sorted(e["dominios"])} for e in
                    sorted(entre.values(), key=lambda e: -(e["phishing"] + e["legitimos"]))]
    return {"limiar_v1.0": contar(limiar), "limiar_v0.1": contar(limiar_v01), "folhas_entre_limiares": folhas_entre}


def avaliar_conjunto(amostras: list[dict], preditores: dict, phiusiil: dict | None,
                     limiar: dict | None = None) -> dict:
    """limiar (opcional): {"bundle": modelo publicado, "v0.1": limiar da v0.1} para a análise do limiar."""
    rels = {v: avaliar(amostras, prever=p) for v, p in preditores.items()}
    extra = {"efeito_limiar": efeito_limiar(amostras, limiar["bundle"], limiar["v0.1"])} if limiar else {}
    return {
        **extra,
        "n_urls": len(amostras),
        "modelos": {v: resumir(rel, phiusiil) for v, rel in rels.items()},
        "plataformas": plataformas(rels),
        "mudancas": mudancas(rels),
        "falsos_negativos_v1.0": [
            {"url": desarmar(f["url"]), "grupo": grupo(f), "prob": f["prob"], "padrao": f["padrao"]}
            for f in rels["v1.0"]["falsos_negativos"]
        ],
        "falsos_positivos_v1.0": [
            {"url": desarmar(f["url"]), "prob": f["prob"], "origem": f["origem"],
             "com_lista": "phishing" if f["pred_lista"] else "legítimo"}
            for f in rels["v1.0"]["falsos_positivos"]
        ],
    }


def sobreposicao_feeds(antigo: list[dict], novo: list[dict]) -> dict:
    urls_a, urls_n = {a["url"] for a in antigo}, {a["url"] for a in novo}
    dom_a = {dominio_registado(u) for u in urls_a}
    dom_n = {dominio_registado(u) for u in urls_n}
    return {"urls_repetidos": len(urls_a & urls_n), "dominios_novo": len(dom_n),
            "dominios_repetidos": len(dom_a & dom_n)}


# --- Relatório ---------------------------------------------------------------------------------

def _pct(x: float) -> str:
    return f"{x:.1%}"


def _linha_met(nome: str, m: dict) -> str:
    (vn, fp), (fn, vp) = m["matriz_confusao"]
    return (f"| {nome} | {m['n']} | {_pct(m['precisao'])} | {_pct(m['recall'])} | {_pct(m['f1'])} "
            f"| {vn} | {fp} | {fn} | {vp} |")


def secao_conjunto(titulo: str, c: dict) -> list[str]:
    m01, m10 = c["modelos"]["v0.1"], c["modelos"]["v1.0"]
    L = [f"## {titulo}", "",
         f"{c['n_urls']} URLs ({m10['so_modelo']['n']} válidos, {m10['invalidos']} inválidos).", "",
         "### Métricas (phishing = classe positiva)", "",
         "| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP |",
         "|---|---|---|---|---|---|---|---|---|"]
    for v, m in (("v0.1", m01), ("v1.0", m10)):
        L.append(_linha_met(f"{v} - só modelo", m["so_modelo"]))
        L.append(_linha_met(f"{v} - modelo + lista (o que a app mostra)", m["modelo_lista"]))
    if "d05_fora_phiusiil" in m10:
        L += ["", "### Só domínios fora do PhiUSIIL e critério da D05", "",
              "Critério da D05: recall ≥ 90% **e** precisão ≥ 50%. Aqui só entram os URLs cujo domínio registado "
              "não existe no CSV do PhiUSIIL (treino, validação e teste), porque nos outros o modelo pode só "
              "estar a lembrar-se do domínio.", "",
              "| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP | D05 |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for v, m in (("v0.1", m01), ("v1.0", m10)):
            for chave, nome in (("so_modelo", "só modelo"), ("modelo_lista", "modelo + lista")):
                met = m[f"fora_phiusiil_{chave}"]
                estado = "cumpre" if m["d05_fora_phiusiil"][chave]["cumpre"] else "falha"
                L.append(_linha_met(f"{v} - {nome}", met)[:-1] + f"| {estado} |")
    L += ["", "### Resultado por categoria (só modelo)", "",
          "No phishing dos feeds, \"plataforma de alojamento\" são domínios partilhados onde qualquer pessoa cria "
          "um site (lista `HOSTING_PLATFORMS` da TAR16); \"encurtador\" são serviços como bit.ly.", "",
          "| Categoria | Classe real | n | Acertos v0.1 | Acertos v1.0 | Diferença |",
          "|---|---|---|---|---|---|"]
    for nome in sorted(m10["grupos"]):
        g10, g01 = m10["grupos"][nome], m01["grupos"].get(nome, {"acertos": 0})
        classe = "phishing" if g10["classe"] == 1 else "legítimo"
        dif = g10["acertos"] - g01["acertos"]
        L.append(f"| {nome} | {classe} | {g10['n']} | {g01['acertos']} ({g01['acertos'] / g10['n']:.0%}) "
                 f"| {g10['acertos']} ({g10['acertos'] / g10['n']:.0%}) | {dif:+d} |")
    if c["plataformas"]:
        L += ["", "### Plataformas de alojamento", "",
              "O modelo só vê o domínio registado, por isso todos os URLs da mesma plataforma recebem a mesma "
              "probabilidade: a plataforma inteira é detetada ou nenhum URL dela é.", "",
              "| Plataforma | URLs | Detetados v0.1 | Detetados v1.0 | Prob. v1.0 |", "|---|---|---|---|---|"]
        for d in c["plataformas"]:
            L.append(f"| `{desarmar(d['dominio'])}` | {d['n']} | {d['v0.1']} | {d['v1.0']} | {d.get('prob_v1.0', 0):.3f} |")
    el = c.get("efeito_limiar")
    if el:
        a, b = el["limiar_v1.0"], el["limiar_v0.1"]
        L += ["", "### De onde vem a subida do recall: o modelo ou o limiar?", "",
              "A v1.0 (só modelo) com o seu limiar e com o limiar da v0.1. Se a diferença desaparece com o limiar "
              "da v0.1, a subida vem do limiar mais baixo e não de o modelo separar melhor os URLs.", "",
              "| v1.0 com o limiar | Phishing detetado | Legítimos marcados como phishing |", "|---|---|---|",
              f"| {a['limiar']} (v1.0) | {a['vp']} de {a['phishing']} | {a['fp']} |",
              f"| {b['limiar']} (v0.1) | {b['vp']} de {b['phishing']} | {b['fp']} |", ""]
        if el["folhas_entre_limiares"]:
            L += ["Folhas da árvore da v1.0 com probabilidade entre os dois limiares (são estas decisões que mudam):", "",
                  "| Folha | Prob. | Phishing | Legítimos | Domínios registados |", "|---|---|---|---|---|"]
            for f in el["folhas_entre_limiares"]:
                doms = ", ".join(f"`{d}`" for d in f["dominios"][:12]) + (" …" if len(f["dominios"]) > 12 else "")
                L.append(f"| {f['folha']} | {f['prob']:.3f} | {f['phishing']} | {f['legitimos']} | {doms} |")
            L += ["", "Na mesma folha, o modelo não distingue o phishing dos legítimos: vê-os com as mesmas "
                  "características, por isso decide os dois da mesma forma."]
    mud = c["mudancas"]
    L += ["", "### O que mudou da v0.1 para a v1.0 (só modelo)", "",
          f"{len(mud['ganhos'])} URLs passaram a estar certos e {len(mud['perdas'])} passaram a estar errados.", ""]
    for nome, itens in (("Passaram a estar certos", mud["ganhos"]), ("Passaram a estar errados", mud["perdas"])):
        if not itens:
            continue
        contagem: dict[str, int] = {}
        for i in itens:
            contagem[i["grupo"]] = contagem.get(i["grupo"], 0) + 1
        L.append(f"- {nome}: " + ", ".join(f"{g} {n}" for g, n in sorted(contagem.items(), key=lambda kv: -kv[1])) + ".")
    if c["falsos_positivos_v1.0"]:
        L += ["", "### Falsos positivos da v1.0 (legítimos marcados como phishing)", "",
              "| URL (desativado) | Prob. v1.0 | Com a lista |", "|---|---|---|"]
        for f in c["falsos_positivos_v1.0"]:
            L.append(f"| `{f['url']}` | {f['prob']:.3f} | {f['com_lista']} |")
    L.append("")
    return L


def resumo(r: dict) -> list[str]:
    """Tabela de resumo v0.1 vs v1.0 e conclusões, escritas a partir dos números (não à mão)."""
    nomes = {"A": "A. conjunto da EVD05", "B": "B. feed novo"}
    L = ["## Resumo: v0.1 vs v1.0", "",
         "| Conjunto | Modelo | Recall (só modelo) | Precisão (só modelo) | Recall fora do PhiUSIIL "
         "| Precisão fora do PhiUSIIL | D05 fora do PhiUSIIL (modelo + lista) |",
         "|---|---|---|---|---|---|---|"]
    for chave, c in r["conjuntos"].items():
        for v in MODELOS:
            m = c["modelos"][v]
            fora = m.get("fora_phiusiil_so_modelo")
            d05 = m.get("d05_fora_phiusiil", {}).get("modelo_lista")
            L.append(f"| {nomes.get(chave, chave)} | {v} | {_pct(m['so_modelo']['recall'])} "
                     f"| {_pct(m['so_modelo']['precisao'])} | {_pct(fora['recall']) if fora else '-'} "
                     f"| {_pct(fora['precisao']) if fora else '-'} "
                     f"| {('cumpre' if d05['cumpre'] else 'falha') if d05 else '-'} |")
    L += ["", "Conclusões (calculadas pelo script):", ""]
    for chave, c in r["conjuntos"].items():
        m01, m10 = c["modelos"]["v0.1"], c["modelos"]["v1.0"]
        frase = (f"- {nomes.get(chave, chave)}: o recall do modelo sobe de {_pct(m01['so_modelo']['recall'])} para "
                 f"{_pct(m10['so_modelo']['recall'])} e a precisão passa de {_pct(m01['so_modelo']['precisao'])} para "
                 f"{_pct(m10['so_modelo']['precisao'])}.")
        el = c.get("efeito_limiar")
        if el:
            b = el["limiar_v0.1"]
            vp01 = m01["so_modelo"]["matriz_confusao"][1][1]
            origem = ("a subida vem do limiar mais baixo, não do modelo" if b["vp"] <= vp01
                      else "parte da subida vem do modelo e o resto do limiar mais baixo")
            frase += (f" Com o limiar da v0.1, a v1.0 detetaria {b['vp']} de {b['phishing']} phishing "
                      f"(a v0.1 deteta {vp01}): {origem}.")
        if "fora_phiusiil_so_modelo" in m10:
            f01, f10 = m01["fora_phiusiil_so_modelo"], m10["fora_phiusiil_so_modelo"]
            frase += (f" Só com domínios fora do PhiUSIIL, o recall passa de {_pct(f01['recall'])} para "
                      f"{_pct(f10['recall'])}.")
        L.append(frase)
    falha = all(not c["modelos"]["v1.0"].get("d05_fora_phiusiil", {}).get(k, {"cumpre": True})["cumpre"]
                for c in r["conjuntos"].values() for k in ("so_modelo", "modelo_lista"))
    L.append("- Critério da D05 (recall ≥ 90% com precisão ≥ 50%) fora do PhiUSIIL: "
             + ("**não cumprido pela v1.0** em nenhum conjunto nem decisão." if falha else "ver as tabelas de cada conjunto."))
    L.append("")
    return L


def relatorio(r: dict) -> str:
    L = ["# EVD22 - Avaliação externa da v1.0 e comparação com a v0.1 (TAR19, TST09)", "",
         f"Gerado por `src/evidencia_tar19.py` em {r['data']} (scikit-learn {r['sklearn']}). "
         "É o TST09 repetido na v1.0, com o método da TAR11 (`src/avaliar_externo.py`). "
         "Durante a execução a rede esteve bloqueada e nenhum URL foi aberto nem resolvido (REQ06). "
         "Todos os URLs desta evidência estão desativados (hxxp, [.]): não abrir.", "",
         "## Modelos comparados", "",
         "| Versão | Colunas | Limiar | SHA-256 / origem |", "|---|---|---|---|",
         f"| v0.1 | 11 | {r['v0.1']['limiar']} | reconstruída (Árvore de Decisão, prof. {r['v0.1']['profundidade']}); "
         "reproduz o EVD03 da v0.1 no teste do PhiUSIIL e a EVD05 no conjunto A |",
         f"| v1.0 | 12 | {r['v1.0']['limiar']} | modelo publicado, `{r['v1.0']['sha256']}` |", "",
         "## Ficheiros de entrada (ver `data/externo/fontes.md`)", "",
         "| Ficheiro | Classe | URLs | SHA-256 |", "|---|---|---|---|"]
    for f in r["ficheiros"]:
        L.append(f"| `{f['nome']}` | {f['classe']} | {f['urls']} | `{f['sha256']}` |")
    if r.get("sobreposicao_feeds"):
        s = r["sobreposicao_feeds"]
        L += ["", f"O feed novo tem {s['dominios_novo']} domínios registados; {s['dominios_repetidos']} já estavam no "
              f"feed da EVD05 e {s['urls_repetidos']} URLs são exatamente iguais."]
    L.append("")
    L += resumo(r)
    L += secao_conjunto("A. Conjunto da EVD05 (mesmos URLs da TAR11)", r["conjuntos"]["A"])
    if "B" in r["conjuntos"]:
        L += secao_conjunto("B. Feed OpenPhish novo + os mesmos legítimos", r["conjuntos"]["B"])
    else:
        L += ["## B. Feed OpenPhish novo", "", "Não avaliado: o ficheiro do feed novo não foi indicado.", ""]
    L += ["## Notas", "",
          "- Falsos negativos da v1.0, com o padrão de cada um, e as listas completas de mudanças estão no `.json`.",
          "- Os legítimos são sites muito conhecidos, a maioria na lista de domínios de confiança, por isso a "
          "precisão \"modelo + lista\" é otimista. A linha \"só modelo\" mostra o modelo sozinho.",
          ""]
    return "\n".join(L)


# --- Execução ----------------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.evidencia_tar19", description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA, help="CSV do PhiUSIIL (para reconstruir a v0.1)")
    ap.add_argument("--feed-novo", type=Path, default=None, help="feed OpenPhish novo (não versionado)")
    args = ap.parse_args(argv)

    with sem_rede():
        bundle = load_bundle()  # verifica o SHA-256 do modelo publicado
        assert bundle["feature_names"] == FEATURE_NAMES, "O modelo publicado não é o da v1.0 (12 colunas)."
        print(f"A reconstruir a v0.1 a partir de {args.data} ...")
        modelo01, limiar01, _ = reconstruir_v01(args.data)
        preditores = {"v0.1": preditor_v01(modelo01, limiar01), "v1.0": predict}
        phiusiil = dominios_phiusiil(args.data)

        legit = ler_ficheiro(LEGITIMOS, 0)
        adv = ler_ficheiro(ADVERSARIAIS, 1)
        feed_a = ler_ficheiro(FEED_EVD05, 1)
        analise = {"bundle": bundle, "v0.1": limiar01}
        conjuntos = {"A": avaliar_conjunto(legit + adv + feed_a, preditores, phiusiil, analise)}

        # A v0.1 reconstruída tem de dar a EVD05 no mesmo conjunto (prova que a comparação é justa).
        evd05 = json.loads(EVD05_JSON.read_text(encoding="utf-8"))
        a01 = conjuntos["A"]["modelos"]["v0.1"]
        assert a01["so_modelo"] == evd05["metricas"], "A v0.1 reconstruída não reproduz a EVD05."
        assert a01["modelo_lista"] == evd05["metricas_com_lista"], "A v0.1 + lista não reproduz a EVD05."

        ficheiros = [(LEGITIMOS, "legítimo", legit), (ADVERSARIAIS, "phishing", adv), (FEED_EVD05, "phishing", feed_a)]
        sob_feeds = None
        if args.feed_novo:
            feed_b = ler_ficheiro(args.feed_novo, 1)
            conjuntos["B"] = avaliar_conjunto(legit + feed_b, preditores, phiusiil, analise)
            ficheiros.append((args.feed_novo, "phishing", feed_b))
            sob_feeds = sobreposicao_feeds(feed_a, feed_b)

    r = {
        "data": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sklearn": sklearn.__version__,
        "v0.1": {"limiar": round(limiar01, 4), "profundidade": modelo01.get_depth()},
        "v1.0": {"limiar": round(float(bundle["threshold"]), 4), "sha256": _sha256(MODEL_PATH)},
        "d05": {"recall": D05_RECALL, "precisao": D05_PRECISAO},
        "ficheiros": [{"nome": f.name, "classe": c, "urls": len(a), "sha256": sha256_ficheiro(f)}
                      for f, c, a in ficheiros],
        "sobreposicao_feeds": sob_feeds,
        "conjuntos": conjuntos,
    }
    assert r["v1.0"]["sha256"] == HASH_PATH.read_text(encoding="utf-8").split()[0]
    SAIDA_JSON.write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    SAIDA_MD.write_text(relatorio(r), encoding="utf-8")

    for nome, c in conjuntos.items():
        for v in MODELOS:
            m = c["modelos"][v]
            linha = f"[{nome}] {v}: só modelo R {m['so_modelo']['recall']:.1%} P {m['so_modelo']['precisao']:.1%}"
            if "d05_fora_phiusiil" in m:
                f = m["fora_phiusiil_so_modelo"]
                linha += f" | fora do PhiUSIIL R {f['recall']:.1%} P {f['precisao']:.1%}"
            print(linha)
    print("Evidências:", SAIDA_MD.relative_to(ROOT), "e", SAIDA_JSON.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
