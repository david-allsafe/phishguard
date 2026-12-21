# PhishGuard

Detetor de URLs de phishing com Regressão Logística e Árvore de Decisão.
Projeto de Desenvolvimento de Software III - CTeSP em Cibersegurança, ISTEC.

A análise é **estática**: o sistema nunca acede ao URL analisado.

## Estrutura

| Pasta / ficheiro | Responsável | Conteúdo |
|---|---|---|
| `data/` | P1 - Leandro Bonito | Dataset (não versionado; ver origem e licença abaixo) |
| `src/features.py` | P1 - Leandro Bonito | `extract_features(url) -> dict` |
| `src/train.py` | P2 - Gonçalo Luz | Treino e comparação RL vs AD |
| `src/predict.py` | P2 - Gonçalo Luz / P3 - Ricardo Leite | `predict(url) -> {label, prob, razoes, razoes_legitimo}` |
| `src/app.py`, `src/web.py`, `src/validation.py` | P3 - Ricardo Leite | Interface (CLI e web) e validação das entradas |
| `tests/` | P4 - David Miranda | Testes unitários (pytest) |
| Avaliação externa e análise em lote (TAR11, TAR12) | P5 - Tiago Vidal | Em desenvolvimento |
| `evidencias/` | Todos | Evidências com o ID (ex.: `EVD03_matriz_confusao.png`) |

## Instalação

```bash
git clone https://github.com/david-allsafe/phishguard.git
cd phishguard
python -m venv .venv           # Linux: python3 -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

Em Ubuntu/Debian, o comando é `python3` e o `venv` precisa de um pacote do sistema:
`sudo apt install python3-venv` (testado em Ubuntu 26.04.1 com Python 3.14).

## Utilização

```bash
python -m src.train                          # treina e gera models/ e evidencias/ (precisa do dataset em data/)
python -m src.evidencia_tar17                # TST03 na v1.0 e EVD20 (não treina; precisa do dataset)
python -m src.app "https://exemplo.com/login" # CLI
python -m src.app --lote urls.txt --saida resultados.csv # CLI em lote (até 1 MB e 1000 URLs)
streamlit run src/web.py                     # interface web em http://localhost:8501
pytest -v                                    # testes
```

O modelo treinado (`models/phishguard.joblib`) está versionado. O formato joblib pode executar
código ao ser carregado, por isso o `predict.py` compara primeiro o SHA-256 do ficheiro com o valor
em `models/phishguard.joblib.sha256`. Um modelo alterado é rejeitado.

Modelo publicado: **v1.0** (TAR17), Árvore de Decisão com 12 colunas, SHA-256
`d0f5a2d62df71ebae1004551488989e3805eff8a067105859fc9c9d25c9069c0`.

### Versão online

O protótipo está publicado no Streamlit Community Cloud: https://phishguard-istec.streamlit.app

A app é publicada a partir do ramo `main` (ficheiro principal `src/web.py`, Python 3.14). Cada
integração no `main` atualiza a app.

### Docker

```bash
docker build -t phishguard .
docker run --rm -p 8501:8501 phishguard
```

## Características do modelo

O modelo da v0.1 recebia 11 valores, pela seguinte ordem:

1. `has_ip` indica um endereço IP.
2. `domain_length` mede o comprimento do nome de domínio, sem o sufixo.
3. `domain_num_hyphens` conta hífens nesse nome.
4. `domain_num_digits` conta dígitos.
5. `domain_digit_ratio` mede a proporção de dígitos.
6. `domain_vowel_ratio` mede a proporção de vogais entre as letras.
7. `domain_entropy` mede a entropia dos caracteres.
8. `domain_has_suspicious_word` assinala palavras da lista de risco no domínio.
9. `tld_length` mede o comprimento do sufixo público.
10. `tld_num_labels` conta as partes desse sufixo.
11. `tld_abused` assinala terminações da lista de TLDs frequentemente abusados.

Após a revisão do PR #38, a TAR16 preparou **uma coluna adicional para o modelo**, usada pela v1.0,
`brand_edit_distance`, calculada apenas sobre o nome do domínio registado, sem sufixo.
A distância de Levenshtein conta inserções, remoções e substituições até à marca mais
próxima da lista `BRANDS`. Uma distância zero também ocorre num domínio oficial.
O valor −1 corresponde a um IP ou à ausência de nome.

O esquema contém 12 colunas. As 11 primeiras usam exatamente os valores da v0.1.
A seleção das linhas e o agrupamento pelo domínio registado também seguem a v0.1.
O parâmetro `legacy=True` de `load_dataset` permite construir as 11 colunas antigas
sobre as mesmas linhas. A TAR17 usou a mesma divisão para comparar as duas versões
([EVD20](evidencias/EVD20_comparacao_v0.1_v1.0.md)). A avaliação externa foi repetida com a v1.0
na TAR19 ([EVD22](evidencias/EVD22_avaliacao_externa_v1.0.md)): o recall sobe (33,6% → 54,1% no
conjunto da EVD05), sobretudo por causa do limiar mais baixo, e a D05 não é cumprida em nenhum conjunto.

Os seis sinais seguintes são fornecidos por `url_signals` e usados nas explicações.

| Sinal explicativo | O que descreve |
|---|---|
| `has_hosting_subdomain` | Presença de um subdomínio de cliente numa plataforma conhecida. |
| `hosting_subdomain_length` | Comprimento desse subdomínio em ASCII. |
| `hosting_subdomain_num_digits` | Número de dígitos nesse subdomínio. |
| `hosting_subdomain_has_suspicious_word` | Presença de uma palavra da lista de risco nesse subdomínio. |
| `has_idn` | Presença de um nome internacionalizado válido, normalizado para punycode. |
| `mixed_script` | Letras de alfabetos diferentes no mesmo rótulo, após descodificação para Unicode. |

A distância à marca dentro do subdomínio também fica disponível em `url_signals` como
sinal descritivo. `extract_features` calcula a distância exclusivamente sobre o nome
registado na representação original da v0.1. A normalização IDNA aplica-se aos sinais
explicativos. A aplicação apresenta alojamento e IDN como contexto, sem os transformar
em regras automáticas de classificação. O caminho, a consulta e o fragmento ficam
fora das características (D02, EVD15).

A [EVD19](evidencias/EVD19_novas_caracteristicas.md) apresenta os valores dos exemplos e
as contagens por classe que motivaram esta alteração. O relatório do `pip-audit` está
em [EVD19_pip_audit.json](evidencias/EVD19_pip_audit.json).
Para repetir os testes específicos, executar `python -m pytest -q tests/test_tar16.py`.

## Resultados da v1.0 (conjunto de teste, 26 309 domínios)

| Modelo | Accuracy | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| Referência (classe maioritária) | 0.753 | 0.000 | 0.000 | 0.000 | 0.500 |
| Regressão Logística (limiar 0.46) | 0.751 | 0.496 | 0.452 | 0.473 | 0.686 |
| **Árvore de Decisão** (prof. 12, limiar 0.47) | 0.754 | 0.504 | 0.481 | 0.492 | 0.711 |

Mesma divisão, semente e pesos da v0.1, com as 12 colunas. Na validação, a profundidade, o limiar e o
modelo foram escolhidos com o critério da D05: o limiar com maior recall entre os que têm precisão ≥ 50%.
**A D05 (recall ≥ 90% com precisão ≥ 50%) não é cumprida**: o recall fica em 0.481. Com o limiar que
chega a 90% de recall na validação, a precisão no teste cai para 0.269. A subida do recall face à v0.1
(+0.053) vem sobretudo da nova regra de limiar e custa precisão (de 0.590 para 0.504). A coluna
`brand_edit_distance` acrescenta pouco. A comparação completa, a revisão da D01 e da D04 e o TST03 estão na
[EVD20](evidencias/EVD20_comparacao_v0.1_v1.0.md). Valores completos em
`evidencias/EVD03_resultados_treino.json` e `evidencias/EVD03_matriz_confusao.png`.

## Resultados da v0.1 (conjunto de teste, 26 309 domínios)

| Modelo | Accuracy | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| Referência (classe maioritária) | 0.753 | 0.000 | 0.000 | 0.000 | 0.500 |
| Regressão Logística (limiar 0.47) | 0.763 | 0.524 | 0.439 | 0.478 | 0.686 |
| **Árvore de Decisão** (prof. 10, limiar 0.51) | 0.785 | 0.590 | 0.428 | 0.496 | 0.708 |

Divisão 70/15/15 estratificada, semente 42 e pesos de classe equilibrados. A profundidade da
árvore e os limiares foram escolhidos no conjunto de validação (limiar com o F1 máximo). Os valores
completos estão em `evidencias/EVD03_resultados_treino_v0.1.json` e `evidencias/EVD03_matriz_confusao_v0.1.png`.

## Limitações

- **Fuga de informação no dataset.** No PhiUSIIL, todos os URLs legítimos são páginas iniciais
  `https://www.` sem caminho. A primeira versão, treinada com o URL completo, obteve 99,6% de
  accuracy, mas classificava `https://pt.wikipedia.org/wiki/Phishing` como phishing: o modelo
  tinha aprendido a regra "URL com caminho = phishing". Por isso, o modelo da v0.1 passou a usar apenas
  características do **domínio registado**. Os restantes sinais (HTTPS, `@`, subdomínios, palavras
  suspeitas) são mostrados como razões e não entram na decisão. Os testes `test_sanidade_*`
  confirmam este comportamento com URLs que não pertencem ao dataset.
- Usando apenas o domínio, o modelo não deteta cerca de 52% dos domínios de phishing do conjunto
  de teste (recall 0.48 na v1.0; 0.43 na v0.1). Muitos destes domínios têm um aspeto normal e só se distinguem pelo
  conteúdo da página, que o projeto não analisa (REQ06).
- As listas de TLDs e de palavras suspeitas foram definidas por nós e não são exaustivas.
- **Razões nos resultados de phishing** (TAR18). Um resultado de phishing mostra pelo menos 3
  razões sempre que há forma honesta de as dar: primeiro as regras sobre o URL (incluindo encurtadores,
  domínios falsos no início do endereço e marcas imitadas), depois até 2 características da Árvore de Decisão que mais aumentaram o risco,
  marcadas com "Segundo o modelo", e, se ainda faltar, a probabilidade estimada (com aviso de caso
  duvidoso perto do limiar). Não se acrescentam frases vazias: os poucos casos com 2 razões estão
  contados na EVD21. Os passos do modelo descrevem o que era mais comum no phishing do treino, não uma
  prova sobre o site. A lista de encurtadores foi definida por nós e não é exaustiva. Testes:
  `python -m pytest -q tests/test_tar18.py`.
- **Lista de domínios de confiança** (`src/dominios_confianca.py`, TAR12). Como o modelo só vê o
  domínio registado, dava 35–44% de risco a sites oficiais muito conhecidos (ex.: `wikipedia.org`,
  `cgd.pt`). Para 51 domínios oficiais (Estado, bancos, CTT, operadoras, ISTEC e serviços
  internacionais), confirmados um a um na página oficial e/ou na Wikipédia, a app devolve 1% de
  risco e **o modelo não decide**: o resultado mostra `origem = "lista_confianca"`. A lista só se
  aplica ao domínio registado exato, sem IP nem IDN, sem subdomínios com conteúdo de utilizadores
  (ex.: `sites.google.com`, `forms.office.com`) e sem nada com aspeto de outro domínio ou URL no
  caminho ou na consulta (redirecionamentos abertos). Em todos os outros casos decide o modelo.
  A lista não é exaustiva, tem de ser mantida à mão e um site oficial comprometido continuaria a
  aparecer com 1%. Os testes do modelo (TST01) correm com a lista desligada.

## Fluxo de trabalho

1. Escolher uma issue (TAR01–TAR13) e criar um ramo com o respetivo ID: `git checkout -b TAR02-features`
2. Identificar cada commit com o ID da tarefa: `TAR02: adicionar contagem de subdomínios`
3. Abrir um pull request para revisão por outro elemento da equipa.
4. Integrar no `main` só depois da aprovação.

**Nunca** fazer commit de palavras-passe, tokens ou dados pessoais.

## Dataset

- Origem: PhiUSIIL Phishing URL Dataset - Prasad, A. & Chandra, S. (2024), *Computers & Security*,
  doi:10.1016/j.cose.2023.103545. UCI ML Repository (id 967) e Mendeley Data (doi:10.17632/shwpxscxy2).
  Cópia descarregada de `github.com/xxxinmeng02/phiusiil-phishing` (`CSCloud_data/data/original/phiusiil.zip`).
- Licença: CC BY 4.0
- Transferência original (TAR01): 04/11/2026, a partir do site da UCI. Cópia usada no treino: 25/11/2026
- Ficheiro: `data/PhiUSIIL_Phishing_URL_Dataset.csv`, SHA-256
  `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`
  (235 795 linhas: 134 850 legítimas e 100 945 de phishing, de acordo com os valores oficiais)
- Nota: no dataset, `label` 1 = legítimo e 0 = phishing. O `train.py` inverte para 1 = phishing.

## Conjunto de Dados — TAR01

### Origem dos Dados

- **Nome:** PhiUSIIL Phishing URL Dataset
- **Fonte:** UCI Machine Learning Repository
- **Referência:** FNT01
- **Ligação:** https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **Licença:** Creative Commons Atribuição 4.0 Internacional (CC BY 4.0)
- **Data de transferência:** 04/11/2026

### Seleção do Conjunto de Dados

O conjunto de dados PhiUSIIL foi selecionado por disponibilizar endereços URL em formato de texto, permitindo extrair características diretamente a partir dos mesmos, sem necessidade de aceder aos respetivos sítios Web.

Esta abordagem permite cumprir o requisito REQ06, que estabelece que a análise dos endereços URL deve ser realizada sem efetuar pedidos de rede aos sítios analisados.

### Preparação e Limpeza dos Dados

O conjunto de dados original continha **235 795 registos e 56 colunas**.

Durante a preparação e limpeza dos dados, foram realizadas as seguintes operações:

1. Seleção das colunas `URL` e `label`, necessárias para o desenvolvimento do projeto.
2. Verificação da existência de valores nulos.
3. Identificação de endereços URL duplicados.
4. Verificação da existência de endereços URL com classificações contraditórias.
5. Remoção de 425 ocorrências duplicadas.
6. Verificação da existência de endereços URL vazios, sem os prefixos HTTP/HTTPS ou com classificações inválidas.

Após estas operações, obteve-se um conjunto de dados limpo com **235 370 registos**.

### Classificação dos Endereços URL

O conjunto de dados utiliza duas classes:

- `0` — *Phishing*: endereço URL associado a uma tentativa de fraude.
- `1` — *Legítimo*: endereço URL considerado legítimo.

Esta classificação será utilizada no treino e na avaliação dos modelos de aprendizagem automática do projeto PhishGuard.

### Reprodução do Processo de Preparação dos Dados

Devido à dimensão do ficheiro, o dataset não é versionado no repositório. Para reproduzir a preparação:

1. Descarregar o CSV para `data/PhiUSIIL_Phishing_URL_Dataset.csv`.
2. Executar `python limpar_dataset.py`, que gera `data/dataset_limpo.csv`.
3. Executar `python explorar_dataset.py` para repetir as verificações.

Evidência: `evidencias/EVD07_limpeza_dataset.png`.

