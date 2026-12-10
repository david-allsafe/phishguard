# EVD20 - Comparação v0.1 vs v1.0 e critério da D05 (TAR17, REQ02)

Gerado por `src/evidencia_tar17.py` em 2026-12-10T16:48:50+00:00 (scikit-learn 1.9.1). Dataset PhiUSIIL, SHA-256 `a236549c…d1c6`, 175 388 domínios; divisão 70/15/15 estratificada, semente 42 (122771 / 26308 / 26309), igual à da v0.1. As escolhas (profundidade, limiar e modelo) foram feitas na validação; o teste só foi usado no fim. Durante a execução a rede esteve bloqueada e nenhum URL foi aberto nem resolvido (REQ06).

## 1. Resultado face à D05 (TST03 repetido na v1.0)

Critério da D05: recall ≥ 90% **e** precisão ≥ 50% no conjunto de teste.

| Critério | Exigido | v1.0 (teste) | Estado |
|---|---|---|---|
| Recall | ≥ 0.90 | 0.481 | falha |
| Precisão | ≥ 0.50 | 0.504 | cumpre |

**D05 não cumprida.** Modelo publicado: Árvore de Decisão (prof. 12), limiar 0.4650, SHA-256 `d0f5a2d62df71ebae1004551488989e3805eff8a067105859fc9c9d25c9069c0`. Medido outra vez no teste, dá exatamente os valores do EVD03.

Melhor ponto para o recall da D05: com o limiar 0.3796 (o maior com recall ≥ 90% na validação), o teste dá recall 0.940 mas precisão 0.269 e 16653 falsos positivos (84% dos legítimos). Nenhum limiar cumpre os dois valores ao mesmo tempo, por isso o critério não foi baixado: regista-se a falha.

## 2. Tabela v0.1 vs v1.0 (conjunto de teste, 26 309 domínios)

| Versão / modelo | Colunas | Limiar | Precisão | Recall | F1 | ROC AUC | VP | FN | FP | Δ recall vs v0.1 |
|---|---|---|---|---|---|---|---|---|---|---|
| v0.1 - Regressão Logística | 11 | 0.470 | 0.524 | 0.439 | 0.478 | 0.686 | 2858 | 3651 | 2592 | +0.011 |
| **v0.1 - Árvore de Decisão** (prof. 10, publicada) | 11 | 0.515 | 0.590 | 0.428 | 0.496 | 0.708 | 2785 | 3724 | 1934 | +0.000 |
| v1.0 - Regressão Logística | 12 | 0.462 | 0.496 | 0.452 | 0.473 | 0.685 | 2942 | 3567 | 2994 | +0.024 |
| **v1.0 - Árvore de Decisão** (prof. 12, publicada) | 12 | 0.465 | 0.504 | 0.481 | 0.492 | 0.711 | 3129 | 3380 | 3081 | +0.053 |

VP = phishing detetado, FN = phishing não detetado, FP = legítimo marcado como phishing. A referência que prevê sempre "legítimo" tem recall 0 e accuracy 0,753. Matrizes de confusão: `EVD03_matriz_confusao_v0.1.png` e `EVD03_matriz_confusao.png` (v1.0).

## 3. De onde vem a diferença: nova coluna ou nova regra de limiar?

Cada linha repete o treino com as mesmas escolhas na validação, mudando só as colunas e/ou a regra (F1 máximo, como na v0.1, ou maior recall com precisão ≥ 50%, como na v1.0).

| Variante | Modelo escolhido | Prof. | Limiar | Precisão | Recall | F1 | FN | FP |
|---|---|---|---|---|---|---|---|---|
| 11 colunas, regra F1 (v0.1) | Árvore de Decisão | 10 | 0.515 | 0.590 | 0.428 | 0.496 | 3724 | 1934 |
| 11 colunas, regra D05 | Árvore de Decisão | 12 | 0.473 | 0.540 | 0.460 | 0.497 | 3518 | 2544 |
| 12 colunas, regra F1 | Árvore de Decisão | 8 | 0.503 | 0.576 | 0.439 | 0.498 | 3654 | 2099 |
| 12 colunas, regra D05 (v1.0) | Árvore de Decisão | 12 | 0.465 | 0.504 | 0.481 | 0.492 | 3380 | 3081 |

Com a mesma regra, a coluna `brand_edit_distance` muda o recall de 0.428 para 0.439 (regra F1) e de 0.460 para 0.481 (regra D05): em média +0.016. Com as mesmas colunas, a regra da D05 muda o recall em média +0.037. A subida do recall da v1.0 vem sobretudo da regra de limiar. Em troca, os falsos positivos passam de 1934 para 3081 e a precisão de 0.590 para 0.504.

## 4. Revisão da D01 (qual modelo fica)

Na validação, com a regra da D05, a Árvore de Decisão chega a recall 0.479 (precisão 0.508) e a Regressão Logística a 0.455 (precisão 0.500). No teste, a árvore também tem mais recall, F1 e ROC AUC do que a Regressão Logística (secção 2). **A D01 mantém-se: fica a Árvore de Decisão**, agora com profundidade 12.

Na árvore publicada, `brand_edit_distance` é a 10.ª de 12 colunas em importância (Gini 0.015). As mais importantes são `tld_abused` (0.470), `domain_digit_ratio` (0.174), `tld_length` (0.080).

## 5. Revisão da D04 (a lista de domínios de confiança ainda é precisa?)

Os 51 domínios da lista foram avaliados só pelo modelo, com `https://www.<domínio>/`, sem abrir nenhum endereço.

| Avaliação | v0.1 (só modelo) | v1.0 (só modelo) | v1.0 com a lista (aplicação) |
|---|---|---|---|
| Domínios oficiais da lista marcados como phishing | 2 de 51 | 9 de 51 | 0 de 51 |
| Legítimos externos (`data/externo/legitimos.txt`) marcados como phishing | 2 de 61 | 11 de 61 | 3 de 61 |

Domínios oficiais que a v1.0 marca como phishing sem a lista: `autenticacao.gov.pt` (60%), `bancoctt.pt` (54%), `cmvm.pt` (50%), `ctt.pt` (50%), `netflix.com` (47%), `python.org` (49%), `sns24.gov.pt` (100%), `spotify.com` (47%), `whatsapp.com` (47%).

**A D04 mantém-se: a lista ainda é precisa.** Sem a lista, a v1.0 marca como phishing 9 domínios oficiais (mais do que os 2 da v0.1). Com o limiar da v0.1 (0.515), a v1.0 só marcaria 3: os restantes vêm do limiar mais baixo (0.465). Nos legítimos externos, os falsos alarmes do modelo sozinho passam de 2 para 11 em 61; com a lista ficam 3. A lista continua a evitar estes alarmes, com as limitações já descritas no README (não é exaustiva e é mantida à mão).
