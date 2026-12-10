"""Reproduz a EVD19 a partir das amostras locais da EVD05, sem treino nem previsão."""

import argparse
import hashlib
import json
from pathlib import Path

from src.avaliar_externo import ler_ficheiro
from src.features import TAR16_SIGNAL_NAMES, extract_features, url_signals

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidencias"
EXTERNO = ROOT / "data" / "externo"
SAIDA = EVID / "EVD19_novas_caracteristicas.md"


def _fonte_verificada(path: Path, assinatura: str, classe: int) -> list[dict]:
    # O Git pode converter os fins de linha entre Windows e Linux.
    raw = path.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if not any(hashlib.sha256(b).hexdigest() == assinatura
               for b in (raw, lf, lf.replace(b"\n", b"\r\n"))):
        raise ValueError(f"{path.name} não corresponde à amostra da EVD05.")
    return ler_ficheiro(path, classe)


DISTRIBUICAO = EVID / "EVD19_distribuicao_phiusiil.json"


def _valores(url: str) -> dict:
    sinais = url_signals(url)
    sinais["registered_brand_distance"] = extract_features(url)["brand_edit_distance"]
    return sinais


def guardar_distribuicao(path: Path) -> None:
    import pandas as pd
    from src.train import prepare_dataset

    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    dados = json.loads(DISTRIBUICAO.read_text(encoding="utf-8"))
    if sha != dados["antes"]["sha256"]:
        raise ValueError("O CSV não corresponde à assinatura do PhiUSIIL usada nesta revisão.")
    df, info = prepare_dataset(path)
    valores = pd.DataFrame([_valores(u) for u in df["URL"]])
    resultado = {"sha256": sha, "n": len(df), "por_classe": {}, "selecao": info}
    for label, nome in ((1, "legitimo"), (0, "phishing")):
        classe = valores[df["label"] == label]
        resultado["por_classe"][nome] = {
            "n": len(classe),
            "positivos": {k: int((classe[k] > 0).sum()) for k in TAR16_SIGNAL_NAMES},
            "distancia_modelo_min": float(classe.registered_brand_distance.min()),
            "distancia_modelo_max": float(classe.registered_brand_distance.max()),
            "distancia_modelo_zero": int((classe.registered_brand_distance == 0).sum()),
        }
    dados["depois"] = resultado
    DISTRIBUICAO.write_text(json.dumps(dados, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def distribuicao_documentada() -> list[str]:
    dados = json.loads(DISTRIBUICAO.read_text(encoding="utf-8"))
    linhas = ["## Contagens por classe e decisão da revisão", "",
              "Foi adotada a opção (a) do pedido de revisão. Os seis sinais de alojamento e IDN "
              "passam para as explicações. O modelo recebe as 11 características originais e "
              "a distância às marcas calculada apenas no domínio registado. A normalização para "
              "punycode também fica na extração dos sinais explicativos, evitando alterar "
              "os comprimentos e as contagens de hífens das 11 colunas antigas.", "",
              "A mesma URL e o mesmo domínio têm a seleção e o agrupamento da v0.1. "
              "Na TAR17 devem usar-se os mesmos índices de treino, validação e teste para "
              "ambos os modelos, além do conjunto externo. A comparação deve ser recalculada.", ""]
    for chave, titulo in (("antes", "Versão inicial do PR, commit 2e0c01f"),
                          ("depois", "Versão corrigida, agrupada por domínio registado")):
        registo = dados[chave]
        a, b = registo["por_classe"]["legitimo"], registo["por_classe"]["phishing"]
        linhas += ["### " + titulo, "", f"{registo['n']} linhas após preparação do CSV.", "",
                   f"| Sinal maior que zero | Legítimos ({a['n']}) | Phishing ({b['n']}) |",
                   "|---|---:|---:|"]
        for k in TAR16_SIGNAL_NAMES[:-1]:
            linhas.append(f"| `{k}` | {a['positivos'][k]} | {b['positivos'][k]} |")
        linhas += [""]
    a, b = dados["depois"]["por_classe"]["legitimo"], dados["depois"]["por_classe"]["phishing"]
    linhas += ["A distância às marcas usada pelo modelo também foi contada por classe.", "",
               "| Medida | Legítimos | Phishing |", "|---|---:|---:|",
               f"| Distância mínima | {a['distancia_modelo_min']:g} | {b['distancia_modelo_min']:g} |",
               f"| Distância máxima | {a['distancia_modelo_max']:g} | {b['distancia_modelo_max']:g} |",
               f"| Distância igual a zero | {a['distancia_modelo_zero']} | {b['distancia_modelo_zero']} |", "",
               "Há coincidências com marcas em ambas as classes. Estes totais permitem inspecionar "
               "a cobertura, mas a capacidade de generalização terá de ser medida na TAR17/TAR19.", "",
               "As contagens antes da correção foram reproduzidas a partir do commit 2e0c01f. "
               "As contagens corrigidas são reproduzidas com "
               "`python -m src.evidencia_tar16 --dataset data/PhiUSIIL_Phishing_URL_Dataset.csv`. "
               "A assinatura do CSV consta de [EVD19_distribuicao_phiusiil.json](EVD19_distribuicao_phiusiil.json).", ""]
    return linhas


def _tabela(casos: list[tuple[str, str, dict]]) -> list[str]:
    linhas = ["| Caso | Categoria na EVD05 | Aloj. | Comp. | Díg. | Palavra | IDN | Mistura | Dist. | Dist. modelo |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for codigo, categoria, features in casos:
        valores = " | ".join(str(int(features[k])) for k in TAR16_SIGNAL_NAMES + ["registered_brand_distance"])
        linhas.append(f"| {codigo} | {categoria} | {valores} |")
    return linhas


def relatorio(feed: Path | None = None) -> str:
    dados = json.loads((EVID / "EVD05_avaliacao_externa.json").read_text(encoding="utf-8"))
    vistos = set()
    erros = []
    for grupo, prefixo in (("falsos_negativos", "FN"), ("falsos_positivos", "FP")):
        for i, caso in enumerate(dados[grupo], 1):
            url = caso["url"].replace("hxxp", "http", 1).replace("[.]", ".")
            erros.append((f"{prefixo}{i:02}", caso["categoria"], _valores(url)))
            vistos.add(url)

    fontes = [(EXTERNO / "adversariais.txt", "adversariais.txt", "A", 1),
              (EXTERNO / "legitimos.txt", "legitimos.txt", "L", 0)]
    if feed is not None:
        fontes.append((feed, "phishing_openphish.txt", "F", 1))
    outros = []
    for path, nome, prefixo, classe in fontes:
        for i, caso in enumerate(_fonte_verificada(path, dados["ficheiros"][nome], classe), 1):
            url = caso["url"]
            if url not in vistos:
                outros.append((f"{prefixo}{i:02}", caso["categoria"], _valores(url)))
                vistos.add(url)

    fns = [f for caso, _, f in erros if caso.startswith("FN")]
    aloj = sum(f["has_hosting_subdomain"] for f in fns)
    mistos = sum(f["mixed_script"] for f in fns)
    total = dados["metricas"]["n"]
    linhas = [
        "# EVD19 — Revisão das características da TAR16",
        "",
        f"Foram calculados os sinais explicativos e a distância do modelo para {len(vistos)} dos {total} endereços da "
        "[EVD05](EVD05_avaliacao_externa.md), incluindo todos os erros publicados. "
        f"Dos {len(fns)} falsos negativos, {aloj:.0f} têm subdomínio de alojamento e "
        f"{mistos:.0f} têm mistura de alfabetos no mesmo rótulo.",
        "",
        "Cada linha descreve o nome do servidor. Um valor 1 em «IDN» ou uma distância de "
        "0 a uma marca também podem ocorrer num endereço legítimo. A medição do efeito "
        "destes sinais no recall e na precisão exige treino e avaliação posteriores.",
        "",
        *distribuicao_documentada(),
        "",
        "## Como ler as colunas",
        "",
        "| Coluna | Característica | Valor |", "|---|---|---|",
        "| Aloj. | `has_hosting_subdomain` | 1 se há um subdomínio de cliente numa plataforma conhecida. |",
        "| Comp. | `hosting_subdomain_length` | Comprimento desse subdomínio, em caracteres ASCII, incluindo pontos internos. |",
        "| Díg. | `hosting_subdomain_num_digits` | Número de dígitos nesse subdomínio. |",
        "| Palavra | `hosting_subdomain_has_suspicious_word` | 1 se contém uma palavra da lista de risco. |",
        "| IDN | `has_idn` | 1 se o nome considerado contém um rótulo internacionalizado válido. |",
        "| Mistura | `mixed_script` | 1 se há letras de mais de um sistema de escrita no mesmo rótulo. |",
        "| Dist. | `brand_edit_distance` | Menor distância de Levenshtein à lista de marcas. "
        "0 indica coincidência e −1 indica que não há nome para comparar. Este valor descritivo inclui o subdomínio de alojamento. |",
        "| Dist. modelo | `brand_edit_distance` em `extract_features` | Distância apenas ao nome do domínio registado, na representação original da v0.1. |",
        "",
        "## Falsos negativos e falsos positivos",
        "",
        "FN e FP seguem a ordem das duas listas no [JSON da EVD05](EVD05_avaliacao_externa.json). "
        "Os identificadores permitem localizar a amostra sem publicar os endereços nesta tabela.",
        "", *_tabela(erros), "",
        "## Restantes exemplos disponíveis",
        "",
        "A e L indicam a posição do URL nos ficheiros versionados "
        "[adversariais.txt](../data/externo/adversariais.txt) e "
        "[legitimos.txt](../data/externo/legitimos.txt). A numeração começa em 1 e ignora "
        "comentários e linhas em branco. Cada URL consta da tabela uma única vez.",
        "", *_tabela(outros), "",
        "## Reprodução",
        "",
        "Na raiz do projeto, executar `python -m src.evidencia_tar16`. O comando verifica "
        "as assinaturas das fontes locais, lê os endereços como texto e escreve este ficheiro. "
        "O modelo e o treino não são usados.",
    ]
    if feed is None:
        linhas += ["", f"Os {total - len(vistos)} exemplos em falta pertencem ao ficheiro privado "
                   "de OpenPhish e não constam do JSON. Quem tiver a cópia original pode incluir "
                   "esses casos com `python -m src.evidencia_tar16 --feed data/externo/phishing_openphish.txt`. "
                   "O ficheiro tem de corresponder ao SHA-256 registado na EVD05."]
    else:
        linhas += ["", "F indica a posição no ficheiro local de OpenPhish verificado pelo SHA-256 da EVD05."]
    return "\n".join(linhas) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, help="CSV PhiUSIIL original para repetir as contagens por classe.")
    parser.add_argument("--feed", type=Path, help="Cópia local do feed original da EVD05.")
    args = parser.parse_args()
    if args.dataset is not None:
        guardar_distribuicao(args.dataset)
    SAIDA.write_text(relatorio(args.feed), encoding="utf-8")
