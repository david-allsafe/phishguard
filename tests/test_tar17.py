"""TAR17 - Regra de limiar da D05 e coerência do modelo publicado (v1.0). Não precisa do dataset."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.features import FEATURE_NAMES
from src.predict import HASH_PATH, MODEL_PATH, _sha256, load_bundle
from src.train import D05_PRECISAO, D05_RECALL, limiar_d05, ponto_recall_90

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.usefixtures("sem_rede")


class ModeloFixo:
    """Devolve probabilidades dadas, para testar a escolha do limiar sem treinar."""

    def __init__(self, prob):
        self.prob = np.asarray(prob, dtype=float)

    def predict_proba(self, X):
        return np.column_stack([1 - self.prob, self.prob])


def _dados(prob, y):
    return ModeloFixo(prob), pd.DataFrame({"x": range(len(y))}), pd.Series(y)


def test_d05_escolhe_maior_recall_com_precisao_minima():
    # Limiar 0.6: P 1.00 R 0.67 | 0.4: P 0.75 R 1.00 | 0.2: P 0.60 R 1.00 | 0.1: P 0.50 R 1.00
    modelo, X, y = _dados([0.9, 0.6, 0.4, 0.4, 0.2, 0.1], [1, 1, 1, 0, 0, 0])
    ponto = limiar_d05(modelo, X, y)
    assert ponto["recall"] == 1.0
    assert ponto["precisao"] >= D05_PRECISAO
    assert ponto["limiar"] == 0.4  # em empate no recall, fica o de maior precisão
    assert ponto["cumpre_d05"]


def test_d05_nao_baixa_a_precisao_minima():
    # Recall 1.0 só com o limiar 0.15 (precisão 3/7); a regra fica em 0.8 (P 1.00, R 0.67).
    modelo, X, y = _dados([0.9, 0.8, 0.7, 0.15, 0.6, 0.5, 0.2, 0.1, 0.05, 0.01],
                          [1, 1, 0, 1, 0, 0, 0, 0, 0, 0])
    ponto = limiar_d05(modelo, X, y)
    assert ponto["precisao"] >= D05_PRECISAO
    assert ponto["recall"] < D05_RECALL
    assert ponto["limiar"] == 0.8
    assert not ponto["cumpre_d05"]
    melhor_90 = ponto_recall_90(modelo, X, y)  # o ponto registado quando a D05 falha
    assert melhor_90["recall"] >= D05_RECALL and melhor_90["precisao"] < D05_PRECISAO


def test_modelo_publicado_e_a_v10():
    bundle = load_bundle()
    assert bundle["versao"] == "v1.0"
    assert bundle["feature_names"] == FEATURE_NAMES
    evd03 = json.loads((ROOT / "evidencias" / "EVD03_resultados_treino.json").read_text(encoding="utf-8"))
    assert evd03["versao"] == "v1.0"
    assert bundle["model_name"] == evd03["modelo_escolhido"]
    assert bundle["threshold"] == evd03["limiar_escolhido_validacao"][bundle["model_name"]]
    assert set(evd03["d05"]) >= {"cumprida_validacao", "cumprida_teste", "ponto_recall_90"}


def test_sha256_do_modelo_igual_no_readme_e_no_ficheiro():
    sha = HASH_PATH.read_text(encoding="utf-8").split()[0]
    assert sha == _sha256(MODEL_PATH)
    assert sha in (ROOT / "README.md").read_text(encoding="utf-8")


def test_v01_preservada_para_comparacao():
    v01 = json.loads((ROOT / "evidencias" / "EVD03_resultados_treino_v0.1.json").read_text(encoding="utf-8"))
    assert len(v01["features"]) == 11
    assert v01["teste"]["arvore_decisao"]["recall"] == 0.4279
