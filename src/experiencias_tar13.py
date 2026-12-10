"""TAR13 (REQ02) - Análise e melhoria do modelo v0.1 (issue #17).

Este script NÃO substitui o modelo em uso: não grava nada em models/ e não altera o EVD03.
Reutiliza as funções de src/train.py e escreve apenas em evidencias/:
  - EVD12_experiencias_recall.json / .md / .png  (profundidades e limiares vs v0.1)
  - EVD13_importancia_features.json / .png      (importância das 11 características)
  - EVD14_falsos_negativos.md / .csv            (análise de falsos negativos)

Regras seguidas: a profundidade e o limiar são escolhidos no conjunto de VALIDAÇÃO.
O conjunto de teste só é usado no fim, para medir as configurações já escolhidas.

Executar: python -m src.experiencias_tar13 [--data caminho.csv]
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import sklearn  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.inspection import permutation_importance  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_auc_score  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

from src.features import FEATURE_NAMES_V01 as FEATURE_NAMES, split_domain  # noqa: E402
from src.predict import HASH_PATH, MODEL_PATH, _sha256  # noqa: E402
from src.train import DEFAULT_DATA, EVID, SEED, best_threshold, load_dataset, metrics  # noqa: E402

DEPTHS = [4, 6, 8, 10, 12, 14, 16, 20, None]
MIN_LEAF = [1, 5, 20, 50]
RECALL_ALVO = 0.90  # critério do TST03 / REQ02
V01 = {"recall": 0.4279, "f1": 0.4961}  # valores do EVD03 da v0.1
V01_JSON = EVID / "EVD03_resultados_treino_v0.1.json"  # o modelo publicado passou a ser a v1.0 (TAR17)


# ---------------------------------------------------------------- auxiliares
def dominios_alinhados(path: Path) -> pd.DataFrame:
    """Repete os passos de load_dataset() para recuperar o URL e o domínio de cada linha de X."""
    df = pd.read_csv(path, usecols=["URL", "label"], encoding="utf-8-sig")
    df = df.dropna().drop_duplicates(subset="URL")
    df["dominio"] = [".".join(p for p in split_domain(u)[1:] if p) for u in df["URL"]]
    df = df[df["dominio"] != ""]
    n_labels = df.groupby("dominio")["label"].nunique()
    contraditorios = set(n_labels[n_labels > 1].index)
    return df[~df["dominio"].isin(contraditorios)].drop_duplicates(subset="dominio").reset_index(drop=True)


def curva(prob, y):
    prec, rec, thr = precision_recall_curve(y, prob)
    return prec[:-1], rec[:-1], thr


def limiar_fbeta(prob, y, beta):
    """Limiar que maximiza o F-beta na validação (beta=2 dá mais peso ao recall)."""
    p, r, t = curva(prob, y)
    b2 = beta * beta
    f = (1 + b2) * p * r / (b2 * p + r + 1e-12)
    i = int(np.argmax(f))
    return float(t[i]), float(f[i])


def limiar_para_recall(prob, y, alvo):
    """Maior limiar cuja recall na validação é >= alvo (o que perde menos precisão)."""
    p, r, t = curva(prob, y)
    ok = np.where(r >= alvo)[0]
    i = int(ok[-1])  # os limiares estão por ordem crescente; o último que cumpre é o maior
    return float(t[i]), float(p[i]), float(r[i])


def f2(m):
    p, r = m["precision"], m["recall"]
    return round(5 * p * r / (4 * p + r), 4) if (p + r) else 0.0


def arvore(depth, leaf):
    return DecisionTreeClassifier(max_depth=depth, min_samples_leaf=leaf,
                                  class_weight="balanced", random_state=SEED)


# ---------------------------------------------------------------- principal
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA)
    args = ap.parse_args()

    hash_modelo_antes = _sha256(MODEL_PATH)
    print(f"A carregar {args.data} ...")
    X, y, info = load_dataset(args.data, legacy=True)
    meta = dominios_alinhados(args.data)
    assert len(meta) == len(X), "Desalinhamento entre domínios e features"
    info["sha256"] = _sha256(args.data)

    # Mesma divisão da v0.1 (70/15/15, estratificada, semente 42).
    idx = np.arange(len(X))
    i_tr, i_tmp = train_test_split(idx, test_size=0.30, stratify=y, random_state=SEED)
    i_val, i_te = train_test_split(i_tmp, test_size=0.50, stratify=y.iloc[i_tmp], random_state=SEED)
    X_tr, y_tr = X.iloc[i_tr], y.iloc[i_tr]
    X_val, y_val = X.iloc[i_val], y.iloc[i_val]
    X_te, y_te = X.iloc[i_te], y.iloc[i_te]

    # 0) Reconstruir a v0.1 (11 colunas, prof. e limiar do EVD03 da v0.1). Desde a TAR17, o modelo
    #    publicado é a v1.0, por isso a v0.1 é treinada de novo e comparada com o EVD03 da v0.1.
    evd03_v01 = json.loads(V01_JSON.read_text(encoding="utf-8"))
    d_v01 = (evd03_v01["arvore_profundidade_escolhida"], 5)
    thr_v01 = evd03_v01["limiar_escolhido_validacao"]["arvore_decisao"]
    v01 = arvore(*d_v01).fit(X_tr, y_tr)
    v01_teste = metrics(v01, X_te, y_te, thr_v01)
    assert v01_teste == evd03_v01["teste"]["arvore_decisao"], "A v0.1 reconstruída não reproduz o EVD03"
    print("v0.1 (reconstruída) no teste:", v01_teste)

    # 1) Grelha de profundidades x folha mínima, avaliada SÓ na validação.
    grelha = []
    modelos = {}
    for d in DEPTHS:
        for leaf in MIN_LEAF:
            m = arvore(d, leaf).fit(X_tr, y_tr)
            pv = m.predict_proba(X_val)[:, 1]
            t_f1, v_f1 = best_threshold(m, X_val, y_val)
            t_f2, v_f2 = limiar_fbeta(pv, y_val, 2)
            t_r, p_r, r_r = limiar_para_recall(pv, y_val, RECALL_ALVO)
            linha = {"max_depth": d if d is not None else "sem limite", "min_samples_leaf": leaf,
                     "folhas": int(m.get_n_leaves()), "auc_val": round(roc_auc_score(y_val, pv), 4),
                     "f1_max_val": round(v_f1, 4), "limiar_f1": round(t_f1, 4),
                     "f2_max_val": round(v_f2, 4), "limiar_f2": round(t_f2, 4),
                     "precisao_val_com_recall90": round(p_r, 4), "limiar_recall90": round(t_r, 4)}
            grelha.append(linha)
            modelos[(d, leaf)] = m
            print(linha)

    melhor_f1 = max(grelha, key=lambda r: r["f1_max_val"])
    melhor_f2 = max(grelha, key=lambda r: r["f2_max_val"])
    melhor_r90 = max(grelha, key=lambda r: r["precisao_val_com_recall90"])

    def chave(r):
        return (None if r["max_depth"] == "sem limite" else r["max_depth"], r["min_samples_leaf"])

    # 2) Modelos de comparação (para a revisão da D01). Também escolhidos só na validação.
    comparacao = {}
    rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=5, class_weight="balanced",
                                n_jobs=-1, random_state=SEED).fit(X_tr, y_tr)
    hgb = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, class_weight="balanced",
                                         random_state=SEED).fit(X_tr, y_tr)
    for nome, m in {"random_forest": rf, "hist_gradient_boosting": hgb}.items():
        pv = m.predict_proba(X_val)[:, 1]
        comparacao[nome] = {"modelo": m, "auc_val": round(roc_auc_score(y_val, pv), 4),
                            "limiar_f1": best_threshold(m, X_val, y_val)[0],
                            "limiar_f2": limiar_fbeta(pv, y_val, 2)[0],
                            "limiar_recall90": limiar_para_recall(pv, y_val, RECALL_ALVO)[0]}

    # 3) Configurações finais: limiar e hiperparâmetros fixados na validação -> medir no TESTE.
    assert np.allclose(modelos[d_v01].predict_proba(X_te)[:, 1], v01.predict_proba(X_te)[:, 1]), \
        "O retreino da v0.1 na grelha não coincide com a v0.1 reconstruída"
    pv_v01 = v01.predict_proba(X_val)[:, 1]
    configs = [
        ("A. v0.1 (AD prof. 10, limiar F1)", v01, thr_v01),
        ("B. v0.1 com limiar F2", v01, limiar_fbeta(pv_v01, y_val, 2)[0]),
        ("C. v0.1 com limiar recall>=90% (val.)", v01, limiar_para_recall(pv_v01, y_val, RECALL_ALVO)[0]),
        (f"D. AD prof. {melhor_f1['max_depth']}, folha {melhor_f1['min_samples_leaf']} (melhor F1 val.)",
         modelos[chave(melhor_f1)], melhor_f1["limiar_f1"]),
        (f"E. AD prof. {melhor_f2['max_depth']}, folha {melhor_f2['min_samples_leaf']} (melhor F2 val.)",
         modelos[chave(melhor_f2)], melhor_f2["limiar_f2"]),
        (f"F. AD prof. {melhor_r90['max_depth']}, folha {melhor_r90['min_samples_leaf']} (recall>=90% val.)",
         modelos[chave(melhor_r90)], melhor_r90["limiar_recall90"]),
        ("G. Random Forest (limiar F1)", rf, comparacao["random_forest"]["limiar_f1"]),
        ("H. Random Forest (limiar F2)", rf, comparacao["random_forest"]["limiar_f2"]),
        ("I. HistGradientBoosting (limiar F1)", hgb, comparacao["hist_gradient_boosting"]["limiar_f1"]),
        ("J. HistGradientBoosting (limiar F2)", hgb, comparacao["hist_gradient_boosting"]["limiar_f2"]),
        ("K. HistGradientBoosting (recall>=90% val.)", hgb, comparacao["hist_gradient_boosting"]["limiar_recall90"]),
    ]
    tabela = []
    for nome, m, t in configs:
        r = metrics(m, X_te, y_te, t)
        r.update(config=nome, limiar=round(t, 4), f2=f2(r))
        tabela.append(r)
        print(nome, r)

    resultados = {
        "data": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "semente": SEED, "sklearn": sklearn.__version__, "dataset": info,
        "divisao": {"treino": len(i_tr), "validacao": len(i_val), "teste": len(i_te)},
        "v01_referencia_evd03": V01, "v01_reproduzida_no_teste": v01_teste,
        "grelha_validacao": grelha,
        "escolhas_validacao": {"melhor_f1": melhor_f1, "melhor_f2": melhor_f2, "melhor_recall90": melhor_r90},
        "comparacao_validacao": {k: {kk: vv for kk, vv in v.items() if kk != "modelo"} for k, v in comparacao.items()},
        "teste_final": tabela,
    }
    EVID.mkdir(exist_ok=True)
    (EVID / "EVD12_experiencias_recall.json").write_text(json.dumps(resultados, indent=2, ensure_ascii=False), encoding="utf-8")

    md = ["# EVD12 - Experiências de profundidade e limiar (TAR13, REQ02)", "",
          f"Gerado por `src/experiencias_tar13.py` em {resultados['data']} (scikit-learn {sklearn.__version__}, "
          f"semente {SEED}). Mesma divisão da v0.1: {len(i_tr)} / {len(i_val)} / {len(i_te)} domínios.", "",
          "Hiperparâmetros e limiares escolhidos na validação; valores abaixo medidos no **teste**.", "",
          "| Configuração | Limiar | Precision | Recall | F1 | F2 | FN | FP | Δ recall vs v0.1 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in tabela:
        md.append(f"| {r['config']} | {r['limiar']:.3f} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} "
                  f"| {r['f2']:.3f} | {r['fn']} | {r['fp']} | {r['recall'] - V01['recall']:+.3f} |")
    md += ["", "## Grelha na validação (árvore de decisão)", "",
           "| max_depth | min_samples_leaf | folhas | AUC | F1 máx | F2 máx | Precisão c/ recall ≥ 90% |",
           "|---|---|---|---|---|---|---|"]
    for g in grelha:
        md.append(f"| {g['max_depth']} | {g['min_samples_leaf']} | {g['folhas']} | {g['auc_val']:.3f} | "
                  f"{g['f1_max_val']:.3f} | {g['f2_max_val']:.3f} | {g['precisao_val_com_recall90']:.3f} |")
    (EVID / "EVD12_experiencias_recall.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # Gráfico: precisão vs recall na VALIDAÇÃO para a v0.1 e para o HGB.
    fig, ax = plt.subplots(figsize=(7, 4.5))
    for nome, m in [("Árvore v0.1 (prof. 10)", v01), ("HistGradientBoosting", hgb)]:
        p, r, _ = curva(m.predict_proba(X_val)[:, 1], y_val)
        ax.plot(r, p, label=nome)
    ax.axvline(RECALL_ALVO, ls="--", c="grey", lw=1)
    ax.text(RECALL_ALVO - 0.01, 0.55, "recall 90%\n(TST03)", ha="right", fontsize=8, color="grey")
    ax.axhline(y_val.mean(), ls=":", c="grey", lw=1)
    ax.text(0.02, y_val.mean() + 0.01, f"proporção de phishing ({y_val.mean():.2f})", fontsize=8, color="grey")
    ax.scatter([v01_teste["recall"]], [v01_teste["precision"]], c="k", zorder=3, s=20)
    ax.annotate("v0.1 no teste (limiar 0.51)", (v01_teste["recall"], v01_teste["precision"]),
                xytext=(8, 6), textcoords="offset points", fontsize=8)
    ax.set_xlabel("Recall (phishing detetado)")
    ax.set_ylabel("Precisão")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.set_title("Compromisso precisão/recall (conjunto de validação)")
    ax.legend(loc="lower left", bbox_to_anchor=(0, 0.08), frameon=False)
    fig.tight_layout()
    fig.savefig(EVID / "EVD12_precisao_recall.png", dpi=150)
    plt.close(fig)

    # 4) Importância das características (modelo em uso, v0.1).
    gini = dict(zip(FEATURE_NAMES, v01.feature_importances_))
    perm = permutation_importance(v01, X_val, y_val, scoring="roc_auc", n_repeats=10,
                                  random_state=SEED, n_jobs=-1)
    imp = pd.DataFrame({"feature": FEATURE_NAMES, "gini": [gini[f] for f in FEATURE_NAMES],
                        "permutacao_auc": perm.importances_mean, "permutacao_dp": perm.importances_std}
                       ).sort_values("gini", ascending=False)
    (EVID / "EVD13_importancia_features.json").write_text(
        json.dumps(imp.round(4).to_dict(orient="records"), indent=2, ensure_ascii=False), encoding="utf-8")
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), sharey=True)
    ordem = imp.sort_values("gini")
    axes[0].barh(ordem["feature"], ordem["gini"], color="#3b6ea5")
    axes[0].set_title("Importância Gini (árvore v0.1)")
    axes[0].set_xlabel("Redução de impureza (soma = 1)")
    axes[1].barh(ordem["feature"], ordem["permutacao_auc"], xerr=ordem["permutacao_dp"], color="#c07a2c")
    axes[1].set_title("Importância por permutação (validação)")
    axes[1].set_xlabel("Queda média da ROC AUC")
    for ax, col, err in zip(axes, ["gini", "permutacao_auc"], [None, "permutacao_dp"]):
        for yy, (v, e) in enumerate(zip(ordem[col], ordem[err] if err else [0] * len(ordem))):
            ax.text(v + e, yy, f"  {v:.3f}", va="center", fontsize=8)
        ax.margins(x=0.15)
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle("EVD13 - Importância das 11 características (modelo v0.1)")
    fig.tight_layout()
    fig.savefig(EVID / "EVD13_importancia_features.png", dpi=150)
    plt.close(fig)

    # 5) Falsos negativos do modelo em uso (teste): phishing classificado como legítimo.
    prob_te = v01.predict_proba(X_te)[:, 1]
    pred_te = prob_te >= thr_v01
    te = meta.iloc[i_te].copy().reset_index(drop=True)
    te = pd.concat([te, X_te.reset_index(drop=True)], axis=1)
    te["y"], te["prob"], te["pred"] = y_te.to_numpy(), prob_te, pred_te
    fn = te[(te["y"] == 1) & (~te["pred"])]
    tp = te[(te["y"] == 1) & (te["pred"])]
    tn = te[(te["y"] == 0) & (~te["pred"])]
    amostra = fn.sample(n=20, random_state=SEED).sort_values("prob")
    amostra[["dominio", "prob"] + FEATURE_NAMES].round(3).to_csv(EVID / "EVD14_falsos_negativos.csv", index=False)

    def perfil(df):
        tld = df["dominio"].str.rsplit(".", n=1).str[-1]
        return {"n": len(df), "comprimento_medio": round(df["domain_length"].mean(), 1),
                "com_hifen_%": round(100 * (df["domain_num_hyphens"] > 0).mean(), 1),
                "com_digitos_%": round(100 * (df["domain_num_digits"] > 0).mean(), 1),
                "tld_com_%": round(100 * (tld == "com").mean(), 1),
                "tld_abusado_%": round(100 * df["tld_abused"].mean(), 1),
                "palavra_suspeita_%": round(100 * df["domain_has_suspicious_word"].mean(), 1),
                "prob_media": round(df["prob"].mean(), 3)}

    perfis = {"falsos_negativos": perfil(fn), "verdadeiros_positivos": perfil(tp), "verdadeiros_negativos": perfil(tn)}
    (EVID / "EVD14_perfil_erros.json").write_text(json.dumps(perfis, indent=2, ensure_ascii=False), encoding="utf-8")
    md = ["# EVD14 - Amostra de falsos negativos do modelo v0.1 (teste)", "",
          f"{len(fn)} domínios de phishing do teste foram classificados como legítimos (limiar {thr_v01:.4f}). "
          f"Amostra aleatória de 20 (semente {SEED}). Domínios em texto, sem ligação: não abrir.", "",
          "| # | Domínio | Prob. phishing | Compr. | Hífens | Dígitos | TLD abusado | Palavra suspeita |",
          "|---|---|---|---|---|---|---|---|"]
    for k, (_, r) in enumerate(amostra.iterrows(), 1):
        dom = r["dominio"].replace(".", "[.]", 1)
        md.append(f"| {k} | `{dom}` | {r['prob']:.3f} | {int(r['domain_length'])} | {int(r['domain_num_hyphens'])} | "
                  f"{int(r['domain_num_digits'])} | {'sim' if r['tld_abused'] else 'não'} | "
                  f"{'sim' if r['domain_has_suspicious_word'] else 'não'} |")
    md += ["", "## Perfil de todos os erros vs acertos (teste)", "",
           "| Grupo | n | Compr. médio | Com hífen | Com dígitos | TLD .com | TLD abusado | Palavra suspeita | Prob. média |",
           "|---|---|---|---|---|---|---|---|---|"]
    for nome, p in perfis.items():
        md.append(f"| {nome.replace('_', ' ')} | {p['n']} | {p['comprimento_medio']} | {p['com_hifen_%']}% | "
                  f"{p['com_digitos_%']}% | {p['tld_com_%']}% | {p['tld_abusado_%']}% | "
                  f"{p['palavra_suspeita_%']}% | {p['prob_media']} |")
    (EVID / "EVD14_falsos_negativos.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    assert _sha256(MODEL_PATH) == hash_modelo_antes == HASH_PATH.read_text().split()[0], \
        "O modelo em uso foi alterado!"
    print("Modelo em uso inalterado:", hash_modelo_antes)
    print(imp.round(4).to_string(index=False))
    print(json.dumps(perfis, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
