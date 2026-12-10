"""TAR03/TAR04/TAR17 (P2) - Treino e comparação: Regressão Logística vs Árvore de Decisão.

Divisão 70/15/15 estratificada, semente fixa. Exporta o melhor modelo para models/.
v1.0 (TAR17): o limiar, a profundidade da árvore e o modelo são escolhidos na validação com
o critério da D05 (recall >= 90% com precisão >= 50%). Ver limiar_d05().
Executar: python -m src.train [--data caminho.csv]
"""

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
import sklearn  # noqa: E402
from sklearn.dummy import DummyClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    ConfusionMatrixDisplay,
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

from src.features import (  # noqa: E402
    FEATURE_NAMES, FEATURE_NAMES_V01, extract_features, extract_features_v01,
    model_domain,
)
from src.predict import HASH_PATH, MODEL_PATH, _sha256  # noqa: E402

SEED = 42
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
EVID = ROOT / "evidencias"
DT_DEPTHS = [4, 6, 8, 10, 12, 16]
VERSAO = "v1.0"
D05_RECALL = 0.90     # D05: recall mínimo no conjunto de teste
D05_PRECISAO = 0.50   # D05: precisão mínima no conjunto de teste
REGRA_LIMIAR = ("Na validação, o limiar com maior recall entre os que têm precisão >= 50% (D05). "
                "Se algum limiar cumprir a D05, esta regra escolhe-o.")


def prepare_dataset(path: Path) -> tuple[pd.DataFrame, dict]:
    """Seleção de linhas partilhada pelas duas versões e pela evidência EVD19."""
    df = pd.read_csv(path, usecols=["URL", "label"], encoding="utf-8-sig")
    n_raw = len(df)
    df = df.dropna().drop_duplicates(subset="URL").copy()
    n_urls = len(df)
    df["dominio"] = [model_domain(u) for u in df["URL"]]
    df = df[df["dominio"] != ""]
    n_labels = df.groupby("dominio")["label"].nunique()
    contraditorios = set(n_labels[n_labels > 1].index)
    df = df[~df["dominio"].isin(contraditorios)].drop_duplicates(subset="dominio").reset_index(drop=True)
    info = {"linhas_originais": n_raw, "urls_unicos": n_urls,
            "dominios_contraditorios_removidos": len(contraditorios),
            "dominios_unicos_usados": len(df),
            "phishing": int((df["label"] == 0).sum()), "legitimo": int((df["label"] == 1).sum())}
    return df, info


def load_dataset(path: Path, *, legacy: bool = False) -> tuple[pd.DataFrame, pd.Series, dict]:
    df, info = prepare_dataset(path)
    extractor, columns = (extract_features_v01, FEATURE_NAMES_V01) if legacy else (extract_features, FEATURE_NAMES)
    # No PhiUSIIL, label 1 = legítimo e 0 = phishing. Aqui, 1 = phishing.
    y = (1 - df["label"]).astype(int)
    X = pd.DataFrame([extractor(u) for u in df["URL"]], columns=columns)
    return X, y, info


def best_threshold(model, X, y) -> tuple[float, float]:
    """Limiar que maximiza o F1 no conjunto de validação."""
    prob = model.predict_proba(X)[:, 1]
    prec, rec, thr = precision_recall_curve(y, prob)
    f1 = 2 * prec * rec / (prec + rec + 1e-12)
    i = int(np.argmax(f1[:-1]))
    return float(thr[i]), float(f1[i])


def _curva(model, X, y):
    prob = model.predict_proba(X)[:, 1]
    prec, rec, thr = precision_recall_curve(y, prob)
    return prec[:-1], rec[:-1], thr


def _ponto(prec, rec, thr, i) -> dict:
    p, r = float(prec[i]), float(rec[i])
    return {"limiar": round(float(thr[i]), 4), "recall": round(r, 4), "precisao": round(p, 4),
            "f1": round(2 * p * r / (p + r) if p + r else 0.0, 4),
            "cumpre_d05": bool(r >= D05_RECALL and p >= D05_PRECISAO)}


def limiar_d05(model, X, y) -> dict:
    """Limiar escolhido na validação com o critério da D05.

    Entre os limiares com precisão >= 50%, escolhe o de maior recall (em empate, o de maior
    precisão). Se a D05 for possível na validação, o ponto escolhido cumpre-a. Se nenhum
    limiar tiver precisão >= 50%, usa o de maior F1.
    """
    prec, rec, thr = _curva(model, X, y)
    ok = np.where(prec >= D05_PRECISAO)[0]
    if len(ok):
        i = int(ok[np.lexsort((prec[ok], rec[ok]))[-1]])
    else:
        i = int(np.argmax(2 * prec * rec / (prec + rec + 1e-12)))
    return _ponto(prec, rec, thr, i)


def ponto_recall_90(model, X, y) -> dict:
    """Melhor ponto para o recall da D05: maior limiar com recall >= 90% na validação."""
    prec, rec, thr = _curva(model, X, y)
    i = int(np.where(rec >= D05_RECALL)[0][-1])
    return _ponto(prec, rec, thr, i)


def metrics(model, X, y, threshold: float = 0.5) -> dict:
    prob = model.predict_proba(X)[:, 1]
    pred = (prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(accuracy_score(y, pred), 4),
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred, zero_division=0), 4),
        "f1": round(f1_score(y, pred, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y, prob), 4),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA)
    args = ap.parse_args()

    print(f"A carregar {args.data} ...")
    X, y, info = load_dataset(args.data)
    info["sha256"] = _sha256(args.data)
    print(info)

    X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.30, stratify=y, random_state=SEED)
    X_val, X_te, y_val, y_te = train_test_split(X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=SEED)
    info.update(treino=len(X_tr), validacao=len(X_val), teste=len(X_te))

    # Referência de comparação: prevê sempre a classe maioritária.
    baseline = DummyClassifier(strategy="most_frequent").fit(X_tr, y_tr)

    t0 = time.perf_counter()
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED)).fit(X_tr, y_tr)
    t_lr = time.perf_counter() - t0

    # A profundidade da árvore é escolhida com o conjunto de validação (critério da D05).
    # O conjunto de teste só é usado no fim.
    depth_scores = {}
    for d in DT_DEPTHS:
        m = DecisionTreeClassifier(max_depth=d, min_samples_leaf=5, class_weight="balanced", random_state=SEED).fit(X_tr, y_tr)
        depth_scores[d] = limiar_d05(m, X_val, y_val)
    best_depth = max(depth_scores, key=lambda d: (depth_scores[d]["recall"], depth_scores[d]["precisao"]))
    t0 = time.perf_counter()
    dt = DecisionTreeClassifier(max_depth=best_depth, min_samples_leaf=5, class_weight="balanced",
                                random_state=SEED).fit(X_tr, y_tr)
    t_dt = time.perf_counter() - t0

    candidatos = {"regressao_logistica": lr, "arvore_decisao": dt}
    # Só cerca de 25% dos domínios são phishing. Usamos pesos de classe equilibrados
    # e escolhemos o limiar e o modelo na validação, com o critério da D05.
    validacao = {k: limiar_d05(m, X_val, y_val) for k, m in candidatos.items()}
    best_name = max(validacao, key=lambda k: (validacao[k]["recall"], validacao[k]["precisao"]))
    thr = {k: v["limiar"] for k, v in validacao.items()}
    val_f1 = {k: v["f1"] for k, v in validacao.items()}
    # Se a D05 falhar, regista-se também o ponto que chega aos 90% de recall (não é usado).
    recall_90 = {}
    for k, m in candidatos.items():
        ponto = ponto_recall_90(m, X_val, y_val)
        recall_90[k] = {"validacao": ponto, "teste": metrics(m, X_te, y_te, ponto["limiar"])}

    teste = {
        "baseline_classe_maioritaria": metrics(baseline, X_te, y_te),
        "regressao_logistica": metrics(lr, X_te, y_te, thr["regressao_logistica"]),
        "arvore_decisao": metrics(dt, X_te, y_te, thr["arvore_decisao"]),
    }
    escolhido = teste[best_name]
    resultados = {
        "versao": VERSAO,
        "data_treino": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "semente": SEED,
        "sklearn": sklearn.__version__,
        "dataset": info,
        "features": FEATURE_NAMES,
        "criterio_d05": {"recall_min": D05_RECALL, "precisao_min": D05_PRECISAO},
        "regra_limiar": REGRA_LIMIAR,
        "arvore_validacao_por_profundidade": {str(k): v for k, v in depth_scores.items()},
        "arvore_profundidade_escolhida": best_depth,
        "validacao": validacao,
        "f1_validacao": val_f1,
        "limiar_escolhido_validacao": thr,
        "modelo_escolhido": best_name,
        "tempo_treino_s": {"regressao_logistica": round(t_lr, 2), "arvore_decisao": round(t_dt, 2)},
        "teste": teste,
        "d05": {
            "cumprida_validacao": validacao[best_name]["cumpre_d05"],
            "cumprida_teste": bool(escolhido["recall"] >= D05_RECALL and escolhido["precision"] >= D05_PRECISAO),
            "ponto_recall_90": recall_90,
        },
    }

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"model": candidatos[best_name], "model_name": best_name, "threshold": thr[best_name],
                 "versao": VERSAO, "feature_names": FEATURE_NAMES, "resultados": resultados}, MODEL_PATH)
    HASH_PATH.write_text(f"{_sha256(MODEL_PATH)}  {MODEL_PATH.name}\n", encoding="utf-8")

    EVID.mkdir(exist_ok=True)
    (EVID / "EVD03_resultados_treino.json").write_text(json.dumps(resultados, indent=2, ensure_ascii=False),
                                                       encoding="utf-8")
    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    for ax, (nome, m) in zip(axes, candidatos.items()):
        pred = (m.predict_proba(X_te)[:, 1] >= thr[nome]).astype(int)
        ConfusionMatrixDisplay.from_predictions(y_te, pred, display_labels=["legítimo", "phishing"],
                                                ax=ax, colorbar=False, values_format="d")
        ax.set_title(nome.replace("_", " ").capitalize() + " (teste)")
    fig.tight_layout()
    fig.savefig(EVID / "EVD03_matriz_confusao.png", dpi=150)

    print(json.dumps(resultados["teste"], indent=2))
    print(f"Modelo escolhido: {best_name} (limiar {thr[best_name]}) -> {MODEL_PATH}")
    print(f"D05 (recall >= {D05_RECALL:.0%} e precisão >= {D05_PRECISAO:.0%}) no teste: "
          f"{'cumprida' if resultados['d05']['cumprida_teste'] else 'NÃO cumprida'}")
    print(f"SHA-256 do modelo: {_sha256(MODEL_PATH)}")


if __name__ == "__main__":
    main()
