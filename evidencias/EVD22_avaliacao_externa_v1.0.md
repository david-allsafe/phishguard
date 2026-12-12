# EVD22 - Avaliação externa da v1.0 e comparação com a v0.1 (TAR19, TST09)

Gerado por `src/evidencia_tar19.py` em 2026-12-11T22:33:20+00:00 (scikit-learn 1.9.1). É o TST09 repetido na v1.0, com o método da TAR11 (`src/avaliar_externo.py`). Durante a execução a rede esteve bloqueada e nenhum URL foi aberto nem resolvido (REQ06). Todos os URLs desta evidência estão desativados (hxxp, [.]): não abrir.

## Modelos comparados

| Versão | Colunas | Limiar | SHA-256 / origem |
|---|---|---|---|
| v0.1 | 11 | 0.5146 | reconstruída (Árvore de Decisão, prof. 10); reproduz o EVD03 da v0.1 no teste do PhiUSIIL e a EVD05 no conjunto A |
| v1.0 | 12 | 0.465 | modelo publicado, `d0f5a2d62df71ebae1004551488989e3805eff8a067105859fc9c9d25c9069c0` |

## Ficheiros de entrada (ver `data/externo/fontes.md`)

| Ficheiro | Classe | URLs | SHA-256 |
|---|---|---|---|
| `legitimos.txt` | legítimo | 61 | `1129ec80b1f8cbb867b379ca9c37f96e5bc698559afaf9c2ab8904e6f8fb4486` |
| `adversariais.txt` | phishing | 44 | `899843de811591cde5e1550ceaa26f6a75095762fb63516a50a53a8255b3c3b1` |
| `phishing_openphish.txt` | phishing | 78 | `99e4a751f343a1c8fa38e67441cf27ea39831ce10d66a3e97fd2e87a65f3c5a9` |
| `phishing_openphish_2026-12-11.txt` | phishing | 80 | `c5dd547f793bf4f3f1ad187226296ab7b34075494eb3e56ffe6d49f7b361a39b` |

O feed novo tem 22 domínios registados; 7 já estavam no feed da EVD05 e 0 URLs são exatamente iguais.

## Resumo: v0.1 vs v1.0

| Conjunto | Modelo | Recall (só modelo) | Precisão (só modelo) | Recall fora do PhiUSIIL | Precisão fora do PhiUSIIL | D05 fora do PhiUSIIL (modelo + lista) |
|---|---|---|---|---|---|---|
| A. conjunto da EVD05 | v0.1 | 33.6% | 95.3% | 67.3% | 94.9% | falha |
| A. conjunto da EVD05 | v1.0 | 54.1% | 85.7% | 70.9% | 81.2% | falha |
| B. feed novo | v0.1 | 8.8% | 77.8% | 46.7% | 77.8% | falha |
| B. feed novo | v1.0 | 47.5% | 77.5% | 46.7% | 43.8% | falha |

Conclusões (calculadas pelo script):

- A. conjunto da EVD05: o recall do modelo sobe de 33.6% para 54.1% e a precisão passa de 95.3% para 85.7%. Com o limiar da v0.1, a v1.0 detetaria 38 de 122 phishing (a v0.1 deteta 41): a subida vem do limiar mais baixo, não do modelo. Só com domínios fora do PhiUSIIL, o recall passa de 67.3% para 70.9%.
- B. feed novo: o recall do modelo sobe de 8.8% para 47.5% e a precisão passa de 77.8% para 77.5%. Com o limiar da v0.1, a v1.0 detetaria 7 de 80 phishing (a v0.1 deteta 7): a subida vem do limiar mais baixo, não do modelo. Só com domínios fora do PhiUSIIL, o recall passa de 46.7% para 46.7%.
- Critério da D05 (recall ≥ 90% com precisão ≥ 50%) fora do PhiUSIIL: **não cumprido pela v1.0** em nenhum conjunto nem decisão.

## A. Conjunto da EVD05 (mesmos URLs da TAR11)

183 URLs (183 válidos, 0 inválidos).

### Métricas (phishing = classe positiva)

| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP |
|---|---|---|---|---|---|---|---|---|
| v0.1 - só modelo | 183 | 95.3% | 33.6% | 49.7% | 59 | 2 | 81 | 41 |
| v0.1 - modelo + lista (o que a app mostra) | 183 | 97.6% | 33.6% | 50.0% | 60 | 1 | 81 | 41 |
| v1.0 - só modelo | 183 | 85.7% | 54.1% | 66.3% | 50 | 11 | 56 | 66 |
| v1.0 - modelo + lista (o que a app mostra) | 183 | 95.7% | 54.1% | 69.1% | 58 | 3 | 56 | 66 |

### Só domínios fora do PhiUSIIL e critério da D05

Critério da D05: recall ≥ 90% **e** precisão ≥ 50%. Aqui só entram os URLs cujo domínio registado não existe no CSV do PhiUSIIL (treino, validação e teste), porque nos outros o modelo pode só estar a lembrar-se do domínio.

| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP | D05 |
|---|---|---|---|---|---|---|---|---|---|
| v0.1 - só modelo | 99 | 94.9% | 67.3% | 78.7% | 42 | 2 | 18 | 37 | falha |
| v0.1 - modelo + lista | 99 | 97.4% | 67.3% | 79.6% | 43 | 1 | 18 | 37 | falha |
| v1.0 - só modelo | 99 | 81.2% | 70.9% | 75.7% | 35 | 9 | 16 | 39 | falha |
| v1.0 - modelo + lista | 99 | 95.1% | 70.9% | 81.2% | 42 | 2 | 16 | 39 | falha |

### Resultado por categoria (só modelo)

No phishing dos feeds, "plataforma de alojamento" são domínios partilhados onde qualquer pessoa cria um site (lista `HOSTING_PLATFORMS` da TAR16); "encurtador" são serviços como bit.ly.

| Categoria | Classe real | n | Acertos v0.1 | Acertos v1.0 | Diferença |
|---|---|---|---|---|---|
| arroba | phishing | 6 | 6 (100%) | 6 (100%) | +0 |
| encurtadores | phishing | 6 | 3 (50%) | 4 (67%) | +1 |
| feed: domínio próprio | phishing | 15 | 7 (47%) | 7 (47%) | +0 |
| feed: plataforma de alojamento | phishing | 63 | 1 (2%) | 24 (38%) | +23 |
| geral | legítimo | 45 | 45 (100%) | 37 (82%) | -8 |
| homoglifos | phishing | 10 | 7 (70%) | 7 (70%) | +0 |
| idn_unicode | phishing | 6 | 1 (17%) | 3 (50%) | +2 |
| portugal | legítimo | 16 | 14 (88%) | 13 (81%) | -1 |
| punycode | phishing | 6 | 6 (100%) | 5 (83%) | -1 |
| subdominios_enganadores | phishing | 10 | 10 (100%) | 10 (100%) | +0 |

### Plataformas de alojamento

O modelo só vê o domínio registado, por isso todos os URLs da mesma plataforma recebem a mesma probabilidade: a plataforma inteira é detetada ou nenhum URL dela é.

| Plataforma | URLs | Detetados v0.1 | Detetados v1.0 | Prob. v1.0 |
|---|---|---|---|---|
| `pages[.]dev` | 25 | 0 | 0 | 0.374 |
| `blogspot[.]com` | 16 | 0 | 16 | 0.473 |
| `vercel[.]app` | 6 | 0 | 0 | 0.424 |
| `gitbook[.]io` | 4 | 0 | 0 | 0.424 |
| `netlify[.]app` | 3 | 0 | 3 | 0.473 |
| `workers[.]dev` | 3 | 0 | 3 | 0.473 |
| `weebly[.]com` | 2 | 0 | 0 | 0.424 |
| `craftum[.]io` | 1 | 0 | 1 | 0.537 |
| `godaddysites[.]com` | 1 | 0 | 0 | 0.380 |
| `square[.]site` | 1 | 1 | 1 | 0.825 |
| `wasmer[.]app` | 1 | 0 | 0 | 0.424 |

### De onde vem a subida do recall: o modelo ou o limiar?

A v1.0 (só modelo) com o seu limiar e com o limiar da v0.1. Se a diferença desaparece com o limiar da v0.1, a subida vem do limiar mais baixo e não de o modelo separar melhor os URLs.

| v1.0 com o limiar | Phishing detetado | Legítimos marcados como phishing |
|---|---|---|
| 0.465 (v1.0) | 66 de 122 | 11 |
| 0.5146 (v0.1) | 38 de 122 | 2 |

Folhas da árvore da v1.0 com probabilidade entre os dois limiares (são estas decisões que mudam):

| Folha | Prob. | Phishing | Legítimos | Domínios registados |
|---|---|---|---|---|
| 124 | 0.473 | 23 | 7 | `blogspot[.]com`, `dropbox[.]com`, `netflix[.]com`, `netlify[.]app`, `nytimes[.]com`, `spotify[.]com`, `tinyurl[.]com`, `whatsapp[.]com`, `workers[.]dev` |
| 89 | 0.492 | 2 | 1 | `gооgle[.]com`, `python[.]org`, `pаypal[.]com` |
| 570 | 0.487 | 3 | 0 | `acesso-seguro[.]net`, `netcaixa-acesso[.]com`, `paypal-resolucao[.]com` |
| 22 | 0.497 | 0 | 1 | `ctt[.]pt` |

Na mesma folha, o modelo não distingue o phishing dos legítimos: vê-os com as mesmas características, por isso decide os dois da mesma forma.

### O que mudou da v0.1 para a v1.0 (só modelo)

26 URLs passaram a estar certos e 10 passaram a estar errados.

- Passaram a estar certos: feed: plataforma de alojamento 23, idn_unicode 2, encurtadores 1.
- Passaram a estar errados: geral 8, portugal 1, punycode 1.

### Falsos positivos da v1.0 (legítimos marcados como phishing)

| URL (desativado) | Prob. v1.0 | Com a lista |
|---|---|---|
| `hxxps://www[.]netflix[.]com/browse/genre/34399` | 0.473 | legítimo |
| `hxxps://help[.]netflix[.]com/pt/node/412` | 0.473 | legítimo |
| `hxxps://www[.]whatsapp[.]com/security` | 0.473 | legítimo |
| `hxxps://web[.]whatsapp[.]com/` | 0.473 | legítimo |
| `hxxps://docs[.]python[.]org/3/library/urllib[.]parse[.]html` | 0.492 | legítimo |
| `hxxps://www[.]nytimes[.]com/section/technology` | 0.473 | phishing |
| `hxxps://www[.]dropbox[.]com/login` | 0.473 | phishing |
| `hxxps://www[.]spotify[.]com/pt/account/overview/` | 0.473 | legítimo |
| `hxxps://www[.]ctt[.]pt/particulares/enviar/encomendas` | 0.497 | legítimo |
| `hxxps://www[.]sns24[.]gov[.]pt/servico/` | 1.000 | legítimo |
| `hxxps://www[.]cp[.]pt/passageiros/pt/consultar-horarios` | 0.842 | phishing |

## B. Feed OpenPhish novo + os mesmos legítimos

141 URLs (141 válidos, 0 inválidos).

### Métricas (phishing = classe positiva)

| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP |
|---|---|---|---|---|---|---|---|---|
| v0.1 - só modelo | 141 | 77.8% | 8.8% | 15.7% | 59 | 2 | 73 | 7 |
| v0.1 - modelo + lista (o que a app mostra) | 141 | 87.5% | 8.8% | 15.9% | 60 | 1 | 73 | 7 |
| v1.0 - só modelo | 141 | 77.5% | 47.5% | 58.9% | 50 | 11 | 42 | 38 |
| v1.0 - modelo + lista (o que a app mostra) | 141 | 92.7% | 47.5% | 62.8% | 58 | 3 | 42 | 38 |

### Só domínios fora do PhiUSIIL e critério da D05

Critério da D05: recall ≥ 90% **e** precisão ≥ 50%. Aqui só entram os URLs cujo domínio registado não existe no CSV do PhiUSIIL (treino, validação e teste), porque nos outros o modelo pode só estar a lembrar-se do domínio.

| Modelo e decisão | n | Precisão | Recall | F1 | VN | FP | FN | VP | D05 |
|---|---|---|---|---|---|---|---|---|---|
| v0.1 - só modelo | 59 | 77.8% | 46.7% | 58.3% | 42 | 2 | 8 | 7 | falha |
| v0.1 - modelo + lista | 59 | 87.5% | 46.7% | 60.9% | 43 | 1 | 8 | 7 | falha |
| v1.0 - só modelo | 59 | 43.8% | 46.7% | 45.2% | 35 | 9 | 8 | 7 | falha |
| v1.0 - modelo + lista | 59 | 77.8% | 46.7% | 58.3% | 42 | 2 | 8 | 7 | falha |

### Resultado por categoria (só modelo)

No phishing dos feeds, "plataforma de alojamento" são domínios partilhados onde qualquer pessoa cria um site (lista `HOSTING_PLATFORMS` da TAR16); "encurtador" são serviços como bit.ly.

| Categoria | Classe real | n | Acertos v0.1 | Acertos v1.0 | Diferença |
|---|---|---|---|---|---|
| feed: domínio próprio | phishing | 15 | 7 (47%) | 7 (47%) | +0 |
| feed: plataforma de alojamento | phishing | 65 | 0 (0%) | 31 (48%) | +31 |
| geral | legítimo | 45 | 45 (100%) | 37 (82%) | -8 |
| portugal | legítimo | 16 | 14 (88%) | 13 (81%) | -1 |

### Plataformas de alojamento

O modelo só vê o domínio registado, por isso todos os URLs da mesma plataforma recebem a mesma probabilidade: a plataforma inteira é detetada ou nenhum URL dela é.

| Plataforma | URLs | Detetados v0.1 | Detetados v1.0 | Prob. v1.0 |
|---|---|---|---|---|
| `blogspot[.]com` | 25 | 0 | 25 | 0.473 |
| `pages[.]dev` | 17 | 0 | 0 | 0.374 |
| `vercel[.]app` | 9 | 0 | 0 | 0.424 |
| `github[.]io` | 5 | 0 | 0 | 0.424 |
| `workers[.]dev` | 5 | 0 | 5 | 0.473 |
| `weebly[.]com` | 3 | 0 | 0 | 0.424 |
| `netlify[.]app` | 1 | 0 | 1 | 0.473 |

### De onde vem a subida do recall: o modelo ou o limiar?

A v1.0 (só modelo) com o seu limiar e com o limiar da v0.1. Se a diferença desaparece com o limiar da v0.1, a subida vem do limiar mais baixo e não de o modelo separar melhor os URLs.

| v1.0 com o limiar | Phishing detetado | Legítimos marcados como phishing |
|---|---|---|
| 0.465 (v1.0) | 38 de 80 | 11 |
| 0.5146 (v0.1) | 7 de 80 | 2 |

Folhas da árvore da v1.0 com probabilidade entre os dois limiares (são estas decisões que mudam):

| Folha | Prob. | Phishing | Legítimos | Domínios registados |
|---|---|---|---|---|
| 124 | 0.473 | 31 | 7 | `blogspot[.]com`, `dropbox[.]com`, `netflix[.]com`, `netlify[.]app`, `nytimes[.]com`, `spotify[.]com`, `whatsapp[.]com`, `workers[.]dev` |
| 89 | 0.492 | 0 | 1 | `python[.]org` |
| 22 | 0.497 | 0 | 1 | `ctt[.]pt` |

Na mesma folha, o modelo não distingue o phishing dos legítimos: vê-os com as mesmas características, por isso decide os dois da mesma forma.

### O que mudou da v0.1 para a v1.0 (só modelo)

31 URLs passaram a estar certos e 9 passaram a estar errados.

- Passaram a estar certos: feed: plataforma de alojamento 31.
- Passaram a estar errados: geral 8, portugal 1.

### Falsos positivos da v1.0 (legítimos marcados como phishing)

| URL (desativado) | Prob. v1.0 | Com a lista |
|---|---|---|
| `hxxps://www[.]netflix[.]com/browse/genre/34399` | 0.473 | legítimo |
| `hxxps://help[.]netflix[.]com/pt/node/412` | 0.473 | legítimo |
| `hxxps://www[.]whatsapp[.]com/security` | 0.473 | legítimo |
| `hxxps://web[.]whatsapp[.]com/` | 0.473 | legítimo |
| `hxxps://docs[.]python[.]org/3/library/urllib[.]parse[.]html` | 0.492 | legítimo |
| `hxxps://www[.]nytimes[.]com/section/technology` | 0.473 | phishing |
| `hxxps://www[.]dropbox[.]com/login` | 0.473 | phishing |
| `hxxps://www[.]spotify[.]com/pt/account/overview/` | 0.473 | legítimo |
| `hxxps://www[.]ctt[.]pt/particulares/enviar/encomendas` | 0.497 | legítimo |
| `hxxps://www[.]sns24[.]gov[.]pt/servico/` | 1.000 | legítimo |
| `hxxps://www[.]cp[.]pt/passageiros/pt/consultar-horarios` | 0.842 | phishing |

## Notas

- Falsos negativos da v1.0, com o padrão de cada um, e as listas completas de mudanças estão no `.json`.
- Os legítimos são sites muito conhecidos, a maioria na lista de domínios de confiança, por isso a precisão "modelo + lista" é otimista. A linha "só modelo" mostra o modelo sozinho.
