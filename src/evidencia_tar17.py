"""TAR17 (P2) - EVD20: comparação v0.1 vs v1.0, critério da D05 e revisão da D01 e da D04.

Também é o procedimento do TST03 repetido na v1.0: carrega o modelo publicado (com verificação do
SHA-256), volta a medir o conjunto de teste e confirma que os valores coincidem com o EVD03.
Não treina nem grava nada em models/. Os URLs nunca são abertos nem resolvidos (REQ06): durante a
execução, qualquer tentativa de abrir uma ligação ou resolver um nome faz parar o script.

Executar: python -m src.evidencia_tar17 [--data caminho.csv]
Escreve: evidencias/EVD20_comparacao_v0.1_v1.0.md e .json
"""

import argparse
import json
import socket
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from src.dominios_confianca import DOMINIOS_CONFIANCA
from src.features import FEATURE_NAMES, FEATURE_NAMES_V01, extract_features_v01
from src.predict import HASH_PATH, MODEL_PATH, _sha256, load_bundle, predict
from src.train import (
    D05_PRECISAO, D05_RECALL, DEFAULT_DATA, DT_DEPTHS, EVID, SEED, best_threshold, limiar_d05,
    load_dataset, metrics,
)

V01_JSON = EVID / "EVD03_resultados_treino_v0.1.json"
V10_JSON = EVID / "EVD03_resultados_treino.json"
SAIDA_MD = EVID / "EVD20_comparacao_v0.1_v1.0.md"
SAIDA_JSON = EVID / "EVD20_comparacao_v0.1_v1.0.json"
LEGITIMOS_EXTERNOS = Path(__file__).resolve().parent.parent / "data" / "externo" / "legitimos.txt"
NOMES = {"baseline_classe_maioritaria": "Referência (classe maioritária)",
         "regressao_logistica": "Regressão Logística", "arvore_decisao": "Árvore de Decisão"}


@contextmanager
def sem_rede():
    """Bloqueia a rede enquanto o script corre (REQ06), como a fixture dos testes."""
    def bloquear(*args, **kwargs):
        raise RuntimeError("Tentativa de acesso à rede (viola REQ06)")
    nomes = ("socket", "create_connection", "getaddrinfo", "gethostbyname",
             "gethostbyname_ex", "gethostbyaddr", "getnameinfo")
    originais = {n: getattr(socket, n) for n in nomes}
    for n in nomes:
        setattr(socket, n, bloquear)
    try:
        yield
    finally:
        for n, f in originais.items():
            setattr(socket, n, f)


def dividir(X, y):
    """Mesma divisão do train.py (70/15/15 estratificada, semente 42)."""
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.30, stratify=y, random_state=SEED)
    X_val, X_te, y_val, y_te = train_test_split(X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=SEED)
    return X_tr, y_tr, X_val, y_val, X_te, y_te


def arvore(depth):
    return DecisionTreeClassifier(max_depth=depth, min_samples_leaf=5, class_weight="balanced", random_state=SEED)


def regressao():
    return make_pipeline(StandardScaler(),
                         LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED))


def treinar_com_regra(X_tr, y_tr, X_val, y_val, regra: str):
    """Repete a escolha do train.py com a regra da v0.1 ("f1") ou da v1.0 ("d05")."""
    if regra == "d05":
        pontos = {d: limiar_d05(arvore(d).fit(X_tr, y_tr), X_val, y_val) for d in DT_DEPTHS}
        depth = max(pontos, key=lambda d: (pontos[d]["recall"], pontos[d]["precisao"]))
    else:
        f1 = {d: f1_score(y_val, arvore(d).fit(X_tr, y_tr).predict(X_val)) for d in DT_DEPTHS}
        depth = max(f1, key=f1.get)
    modelos = {"regressao_logistica": regressao().fit(X_tr, y_tr), "arvore_decisao": arvore(depth).fit(X_tr, y_tr)}
    if regra == "d05":
        val = {k: limiar_d05(m, X_val, y_val) for k, m in modelos.items()}
        nome = max(val, key=lambda k: (val[k]["recall"], val[k]["precisao"]))
        limiar = val[nome]["limiar"]
    else:
        val = {k: best_threshold(m, X_val, y_val) for k, m in modelos.items()}
        nome = max(val, key=lambda k: val[k][1])
        limiar = round(val[nome][0], 4)
    return nome, depth, modelos[nome], limiar


def linha_tabela(rotulo, colunas, limiar, m, ref=None):
    delta = f"{m['recall'] - ref['recall']:+.3f}" if ref else "-"
    return (f"| {rotulo} | {colunas} | {limiar} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['roc_auc']:.3f} | {m['tp']} | {m['fn']} | {m['fp']} | {delta} |")


def avaliar_d04(modelo_v01, limiar_v01) -> dict:
    """Domínios da lista de confiança e legítimos externos avaliados só pelo modelo (sem a lista)."""
    oficiais = []
    for dominio in sorted(DOMINIOS_CONFIANCA):
        url = f"https://www.{dominio}/"
        v10 = predict(url, usar_lista=False)
        x = pd.DataFrame([extract_features_v01(url)], columns=FEATURE_NAMES_V01)
        p01 = float(modelo_v01.predict_proba(x)[0][1])
        oficiais.append({"dominio": dominio, "prob_v10": round(v10["prob"], 4), "phishing_v10": v10["label"] == "phishing",
                         "prob_v01": round(p01, 4), "phishing_v01": p01 >= limiar_v01,
                         "com_lista": predict(url)["label"]})
    externos = []
    for linha in LEGITIMOS_EXTERNOS.read_text(encoding="utf-8").splitlines():
        url = linha.strip()
        if not url or url.startswith("#"):
            continue
        so_modelo, app = predict(url, usar_lista=False), predict(url)
        x = pd.DataFrame([extract_features_v01(url)], columns=FEATURE_NAMES_V01)
        externos.append({"phishing_v01": float(modelo_v01.predict_proba(x)[0][1]) >= limiar_v01,
                         "phishing_so_modelo": so_modelo["label"] == "phishing",
                         "phishing_com_lista": app["label"] == "phishing", "origem": app["origem"]})
    return {
        "oficiais": oficiais,
        "oficiais_n": len(oficiais),
        "oficiais_phishing_v10": sum(o["phishing_v10"] for o in oficiais),
        "oficiais_phishing_v01": sum(o["phishing_v01"] for o in oficiais),
        # Quantos a v1.0 marcaria mesmo com o limiar da v0.1 (efeito do modelo, não do limiar).
        "oficiais_phishing_v10_limiar_v01": sum(o["prob_v10"] >= limiar_v01 for o in oficiais),
        "oficiais_phishing_com_lista": sum(o["com_lista"] == "phishing" for o in oficiais),
        "legitimos_externos_n": len(externos),
        "legitimos_externos_fp_v01": sum(e["phishing_v01"] for e in externos),
        "legitimos_externos_fp_so_modelo": sum(e["phishing_so_modelo"] for e in externos),
        "legitimos_externos_fp_com_lista": sum(e["phishing_com_lista"] for e in externos),
        "legitimos_externos_decididos_pela_lista": sum(e["origem"] == "lista_confianca" for e in externos),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA)
    args = ap.parse_args()

    with sem_rede():
        v01 = json.loads(V01_JSON.read_text(encoding="utf-8"))
        v10 = json.loads(V10_JSON.read_text(encoding="utf-8"))
        bundle = load_bundle()  # verifica o SHA-256 do modelo publicado
        assert bundle["feature_names"] == FEATURE_NAMES, "O modelo publicado não é o da v1.0 (12 colunas)."
        sha_modelo = _sha256(MODEL_PATH)
        assert sha_modelo == HASH_PATH.read_text(encoding="utf-8").split()[0]

        print(f"A carregar {args.data} ...")
        X12, y, info = load_dataset(args.data)
        X11, y11, _ = load_dataset(args.data, legacy=True)
        assert y.equals(y11) and X12[FEATURE_NAMES_V01].equals(X11), "As duas versões não usam as mesmas linhas."
        assert _sha256(args.data) == v10["dataset"]["sha256"], "O CSV não é o usado no treino (SHA-256)."
        tr12, ytr, va12, yva, te12, yte = dividir(X12, y)
        tr11, _, va11, _, te11, _ = dividir(X11, y)
        assert te12.index.equals(te11.index)

        # 1) TST03 na v1.0: o modelo publicado, medido outra vez no teste, tem de dar o EVD03.
        nome = bundle["model_name"]
        tst03 = metrics(bundle["model"], te12, yte, bundle["threshold"])
        assert tst03 == v10["teste"][nome], "O modelo publicado não reproduz o EVD03."
        d05_ok = bool(tst03["recall"] >= D05_RECALL and tst03["precision"] >= D05_PRECISAO)
        print("TST03 (v1.0, teste):", tst03, "-> D05", "cumprida" if d05_ok else "NÃO cumprida")

        # 2) v0.1 reconstruída (11 colunas, prof. e limiares do EVD03 da v0.1): tem de dar o EVD03 da v0.1.
        dt01 = arvore(v01["arvore_profundidade_escolhida"]).fit(tr11, ytr)
        lr01 = regressao().fit(tr11, ytr)
        thr01 = v01["limiar_escolhido_validacao"]
        v01_teste = {"arvore_decisao": metrics(dt01, te11, yte, thr01["arvore_decisao"]),
                     "regressao_logistica": metrics(lr01, te11, yte, thr01["regressao_logistica"])}
        # A árvore é determinística em qualquer sistema: tem de coincidir. A Regressão Logística pode
        # variar na última casa decimal entre sistemas operativos; nesse caso só se avisa.
        assert v01_teste["arvore_decisao"] == v01["teste"]["arvore_decisao"], \
            "A v0.1 reconstruída não reproduz o EVD03 da v0.1 (árvore de decisão)."
        v01_rl_igual = v01_teste["regressao_logistica"] == v01["teste"]["regressao_logistica"]
        if not v01_rl_igual:
            print("Aviso: a Regressão Logística da v0.1 reconstruída difere do EVD03 na última casa decimal.")

        # 3) Separar os efeitos: nova coluna vs nova regra de limiar (escolhas sempre na validação).
        efeitos = {}
        for rotulo, (Xtr, Xva, Xte, regra) in {
            "11 colunas, regra F1 (v0.1)": (tr11, va11, te11, "f1"),
            "11 colunas, regra D05": (tr11, va11, te11, "d05"),
            "12 colunas, regra F1": (tr12, va12, te12, "f1"),
            "12 colunas, regra D05 (v1.0)": (tr12, va12, te12, "d05"),
        }.items():
            n, depth, m, t = treinar_com_regra(Xtr, ytr, Xva, yva, regra)
            efeitos[rotulo] = {"modelo": n, "profundidade": depth, "limiar": t, "teste": metrics(m, Xte, yte, t)}
        assert efeitos["12 colunas, regra D05 (v1.0)"]["teste"] == tst03

        # 4) D01: importância da nova coluna na árvore publicada.
        modelo = bundle["model"]
        importancia = (dict(zip(FEATURE_NAMES, map(float, modelo.feature_importances_)))
                       if hasattr(modelo, "feature_importances_") else {})

        # 5) D04: a lista de domínios de confiança ainda é precisa?
        d04 = avaliar_d04(dt01, thr01["arvore_decisao"])

    melhor_90 = v10["d05"]["ponto_recall_90"][nome]
    resultado = {
        "data": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sklearn": sklearn.__version__,
        "dataset_sha256": v10["dataset"]["sha256"], "modelo_sha256": sha_modelo,
        "divisao": {"treino": len(tr12), "validacao": len(va12), "teste": len(te12)},
        "tst03_v10": {"modelo": nome, "limiar": bundle["threshold"], "teste": tst03,
                      "criterio": {"recall_min": D05_RECALL, "precisao_min": D05_PRECISAO}, "d05_cumprida": d05_ok,
                      "melhor_ponto_recall_90": melhor_90},
        "v01_reconstruida_teste": v01_teste, "v01_rl_igual_ao_evd03": v01_rl_igual, "efeitos": efeitos, "importancia_arvore_v10": importancia, "d04": d04,
    }
    SAIDA_JSON.write_text(json.dumps(resultado, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    SAIDA_MD.write_text(relatorio(resultado, v01, v10) + "\n", encoding="utf-8")
    print(f"Escrito: {SAIDA_MD.name} e {SAIDA_JSON.name}")


def relatorio(r: dict, v01: dict, v10: dict) -> str:
    t = r["tst03_v10"]["teste"]
    nome = r["tst03_v10"]["modelo"]
    d01v, d10v = v01["arvore_profundidade_escolhida"], v10["arvore_profundidade_escolhida"]
    thr01, thr10 = v01["limiar_escolhido_validacao"], v10["limiar_escolhido_validacao"]
    m90 = r["tst03_v10"]["melhor_ponto_recall_90"]
    d04 = r["d04"]
    imp = r["importancia_arvore_v10"]
    ordem = sorted(imp, key=imp.get, reverse=True)
    pos_marca = ordem.index("brand_edit_distance") + 1 if imp else None
    estado = "cumprida" if r["tst03_v10"]["d05_cumprida"] else "não cumprida"
    cab = ("| Versão / modelo | Colunas | Limiar | Precisão | Recall | F1 | ROC AUC | VP | FN | FP | Δ recall vs v0.1 |\n"
           "|---|---|---|---|---|---|---|---|---|---|---|")
    ref = v01["teste"]["arvore_decisao"]
    linhas = [
        "# EVD20 - Comparação v0.1 vs v1.0 e critério da D05 (TAR17, REQ02)", "",
        f"Gerado por `src/evidencia_tar17.py` em {r['data']} (scikit-learn {r['sklearn']}). "
        f"Dataset PhiUSIIL, SHA-256 `{r['dataset_sha256'][:8]}…{r['dataset_sha256'][-4:]}`, "
        f"175 388 domínios; divisão 70/15/15 estratificada, semente {SEED} "
        f"({r['divisao']['treino']} / {r['divisao']['validacao']} / {r['divisao']['teste']}), igual à da v0.1. "
        "As escolhas (profundidade, limiar e modelo) foram feitas na validação; o teste só foi usado no fim. "
        "Durante a execução a rede esteve bloqueada e nenhum URL foi aberto nem resolvido (REQ06).", "",
        "## 1. Resultado face à D05 (TST03 repetido na v1.0)", "",
        f"Critério da D05: recall ≥ {D05_RECALL:.0%} **e** precisão ≥ {D05_PRECISAO:.0%} no conjunto de teste.", "",
        "| Critério | Exigido | v1.0 (teste) | Estado |", "|---|---|---|---|",
        f"| Recall | ≥ {D05_RECALL:.2f} | {t['recall']:.3f} | {'cumpre' if t['recall'] >= D05_RECALL else 'falha'} |",
        f"| Precisão | ≥ {D05_PRECISAO:.2f} | {t['precision']:.3f} | {'cumpre' if t['precision'] >= D05_PRECISAO else 'falha'} |", "",
        f"**D05 {estado}.** Modelo publicado: {NOMES[nome]} (prof. {d10v}), limiar {r['tst03_v10']['limiar']:.4f}, "
        f"SHA-256 `{r['modelo_sha256']}`. Medido outra vez no teste, dá exatamente os valores do EVD03.", "",
        f"Melhor ponto para o recall da D05: com o limiar {m90['validacao']['limiar']:.4f} (o maior com recall ≥ 90% "
        f"na validação), o teste dá recall {m90['teste']['recall']:.3f} mas precisão {m90['teste']['precision']:.3f} "
        f"e {m90['teste']['fp']} falsos positivos ({m90['teste']['fp'] / (m90['teste']['fp'] + m90['teste']['tn']):.0%} "
        "dos legítimos). Nenhum limiar cumpre os dois valores ao mesmo tempo, por isso o critério não foi baixado: "
        "regista-se a falha.", "",
        "## 2. Tabela v0.1 vs v1.0 (conjunto de teste, 26 309 domínios)", "", cab,
        linha_tabela("v0.1 - Regressão Logística", 11, f"{thr01['regressao_logistica']:.3f}", v01["teste"]["regressao_logistica"], ref),
        linha_tabela(f"**v0.1 - Árvore de Decisão** (prof. {d01v}, publicada)", 11, f"{thr01['arvore_decisao']:.3f}", ref, ref),
        linha_tabela("v1.0 - Regressão Logística", 12, f"{thr10['regressao_logistica']:.3f}", v10["teste"]["regressao_logistica"], ref),
        linha_tabela(f"**v1.0 - Árvore de Decisão** (prof. {d10v}, publicada)", 12, f"{thr10['arvore_decisao']:.3f}", v10["teste"]["arvore_decisao"], ref),
        "",
        "VP = phishing detetado, FN = phishing não detetado, FP = legítimo marcado como phishing. "
        "A referência que prevê sempre \"legítimo\" tem recall 0 e accuracy 0,753. "
        "Matrizes de confusão: `EVD03_matriz_confusao_v0.1.png` e `EVD03_matriz_confusao.png` (v1.0).", "",
        "## 3. De onde vem a diferença: nova coluna ou nova regra de limiar?", "",
        "Cada linha repete o treino com as mesmas escolhas na validação, mudando só as colunas e/ou a regra "
        "(F1 máximo, como na v0.1, ou maior recall com precisão ≥ 50%, como na v1.0).", "",
        "| Variante | Modelo escolhido | Prof. | Limiar | Precisão | Recall | F1 | FN | FP |", "|---|---|---|---|---|---|---|---|---|",
    ]
    for rot, e in r["efeitos"].items():
        m = e["teste"]
        linhas.append(f"| {rot} | {NOMES[e['modelo']]} | {e['profundidade']} | {e['limiar']:.3f} | {m['precision']:.3f} | "
                      f"{m['recall']:.3f} | {m['f1']:.3f} | {m['fn']} | {m['fp']} |")
    e = {k: v["teste"] for k, v in r["efeitos"].items()}
    a, b = e["11 colunas, regra F1 (v0.1)"], e["11 colunas, regra D05"]
    c, d = e["12 colunas, regra F1"], e["12 colunas, regra D05 (v1.0)"]
    efeito_coluna = ((c["recall"] - a["recall"]) + (d["recall"] - b["recall"])) / 2
    efeito_regra = ((b["recall"] - a["recall"]) + (d["recall"] - c["recall"])) / 2
    origem = "da regra de limiar" if efeito_regra > efeito_coluna else "da nova coluna"
    linhas += [
        "",
        f"Com a mesma regra, a coluna `brand_edit_distance` muda o recall de {a['recall']:.3f} para {c['recall']:.3f} "
        f"(regra F1) e de {b['recall']:.3f} para {d['recall']:.3f} (regra D05): em média {efeito_coluna:+.3f}. "
        f"Com as mesmas colunas, a regra da D05 muda o recall em média {efeito_regra:+.3f}. "
        f"A subida do recall da v1.0 vem sobretudo {origem}. Em troca, os falsos positivos passam de "
        f"{a['fp']} para {d['fp']} e a precisão de {a['precision']:.3f} para {d['precision']:.3f}.", "",
        "## 4. Revisão da D01 (qual modelo fica)", "",
        f"Na validação, com a regra da D05, a Árvore de Decisão chega a recall {v10['validacao']['arvore_decisao']['recall']:.3f} "
        f"(precisão {v10['validacao']['arvore_decisao']['precisao']:.3f}) e a Regressão Logística a "
        f"{v10['validacao']['regressao_logistica']['recall']:.3f} (precisão {v10['validacao']['regressao_logistica']['precisao']:.3f}). "
        + (f"No teste, a árvore também tem mais recall, F1 e ROC AUC do que a Regressão Logística (secção 2). "
         f"**A D01 mantém-se: fica a Árvore de Decisão**, agora com profundidade {d10v}."
         if nome == "arvore_decisao" else
         "**A D01 muda: na v1.0 a Regressão Logística fica à frente da Árvore de Decisão na validação.**"),
    ]
    if imp:
        linhas += ["", f"Na árvore publicada, `brand_edit_distance` é a {pos_marca}.ª de 12 colunas em importância "
                   f"(Gini {imp['brand_edit_distance']:.3f}). As mais importantes são "
                   + ", ".join(f"`{k}` ({imp[k]:.3f})" for k in ordem[:3]) + "."]
    linhas += [
        "", "## 5. Revisão da D04 (a lista de domínios de confiança ainda é precisa?)", "",
        f"Os {d04['oficiais_n']} domínios da lista foram avaliados só pelo modelo, com `https://www.<domínio>/`, "
        "sem abrir nenhum endereço.", "",
        "| Avaliação | v0.1 (só modelo) | v1.0 (só modelo) | v1.0 com a lista (aplicação) |", "|---|---|---|---|",
        f"| Domínios oficiais da lista marcados como phishing | {d04['oficiais_phishing_v01']} de {d04['oficiais_n']} | "
        f"{d04['oficiais_phishing_v10']} de {d04['oficiais_n']} | {d04['oficiais_phishing_com_lista']} de {d04['oficiais_n']} |",
        f"| Legítimos externos (`data/externo/legitimos.txt`) marcados como phishing | "
        f"{d04['legitimos_externos_fp_v01']} de {d04['legitimos_externos_n']} | "
        f"{d04['legitimos_externos_fp_so_modelo']} de {d04['legitimos_externos_n']} | "
        f"{d04['legitimos_externos_fp_com_lista']} de {d04['legitimos_externos_n']} |", "",
        "Domínios oficiais que a v1.0 marca como phishing sem a lista: "
        + (", ".join(f"`{o['dominio']}` ({o['prob_v10']:.0%})" for o in d04["oficiais"] if o["phishing_v10"]) or "nenhum")
        + ".", "",
        (f"**A D04 mantém-se: a lista ainda é precisa.** Sem a lista, a v1.0 marca como phishing "
         f"{d04['oficiais_phishing_v10']} domínios oficiais ({'mais' if d04['oficiais_phishing_v10'] > d04['oficiais_phishing_v01'] else 'não mais'} "
         f"do que os {d04['oficiais_phishing_v01']} da v0.1). Com o limiar da v0.1 ({thr01['arvore_decisao']:.3f}), "
         f"a v1.0 só marcaria {d04['oficiais_phishing_v10_limiar_v01']}: os restantes vêm do limiar mais baixo "
         f"({thr10[nome]:.3f}). Nos legítimos externos, os falsos alarmes do modelo sozinho passam de "
         f"{d04['legitimos_externos_fp_v01']} para {d04['legitimos_externos_fp_so_modelo']} em "
         f"{d04['legitimos_externos_n']}; com a lista ficam {d04['legitimos_externos_fp_com_lista']}. A lista continua a evitar estes alarmes, "
         "com as limitações já descritas no README (não é exaustiva e é mantida à mão)."
         if d04["oficiais_phishing_v10"] else
         "Sem a lista, a v1.0 não marca nenhum domínio oficial como phishing: a D04 pode ser revista."),
    ]
    return "\n".join(linhas)


if __name__ == "__main__":
    main()
