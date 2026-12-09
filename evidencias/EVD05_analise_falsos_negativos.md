# EVD05 - Análise dos falsos negativos da avaliação externa (TAR11)

Base: `EVD05_avaliacao_externa.md` / `.json`, gerados com `python -m src.avaliar_externo` em 2026-12-09.
Modelo em uso: árvore de decisão (D01), limiar 0.5146. Conjunto externo: 61 legítimos com caminho, 78 phishing do OpenPhish e 44 casos adversariais (183 URLs, 0 inválidos). Nenhum URL foi aberto ou resolvido (REQ06).

## Resumo

| Conjunto | Precisão | Recall | F1 |
|---|---|---|---|
| Teste PhiUSIIL (EVD03) | 59,0 % | 42,8 % | 49,6 % |
| Externo (TAR11) | 95,3 % | 33,6 % | 49,7 % |

No conjunto externo o recall é 33,6 %: o modelo **deixa passar 81 de 122 phishing**. Fica muito longe do REQ02 (recall ≥ 90 %). A precisão externa é alta, mas não é comparável: os legítimos escolhidos são sites muito conhecidos e há mais phishing do que legítimos no conjunto.

## Sobreposição com o PhiUSIIL (verificada)

Nem todo o conjunto externo está "fora do PhiUSIIL". Comparando o domínio registado (o que o modelo vê) com os 175 508 domínios do CSV completo do PhiUSIIL (SHA-256 `a236549c…d1c6`, o do README):

| Grupo | n | Phishing | Legítimos | Precisão | Recall | F1 |
|---|---|---|---|---|---|---|
| Todos | 183 | 122 | 61 | 95,3 % | 33,6 % | 49,7 % |
| Domínio já existe no PhiUSIIL | 84 | 67 | 17 | 100 % | 6,0 % | 11,3 % |
| Domínio novo (fora do PhiUSIIL) | 99 | 55 | 44 | 94,9 % | 67,3 % | 78,7 % |

- Os 62 falsos negativos em plataformas de alojamento (`pages[.]dev`, `blogspot[.]com`, `vercel[.]app`...) estão **todos** em domínios que o PhiUSIIL já tem, marcados como phishing. Mesmo assim o modelo diz "legítimo": como só vê as 11 características do domínio registado, `blogspot[.]com` é igual a muitos domínios legítimos curtos e "limpos". A sobreposição não ajuda o modelo; é aqui que ele mais falha.
- Só com domínios novos, o recall é 67,3 % (37 de 55), acima do teste do PhiUSIIL (42,8 %), mas ainda longe do REQ02. Este grupo tem sobretudo os casos adversariais construídos por nós, que o modelo apanha bem (`@`, punycode, subdomínios enganadores).
- Alguns legítimos externos aparecem no PhiUSIIL só como phishing (`google[.]com`, `x[.]com`, `dropbox[.]com`): no PhiUSIIL há páginas de phishing alojadas nesses serviços.
- A lista completa dos domínios repetidos está em `EVD05_avaliacao_externa.md`.

## Porque falha (81 falsos negativos)

| Padrão | n | % dos FN | Explicação |
|---|---|---|---|
| Plataforma de alojamento gratuito | 62 | 77 % | `pages.dev`, `blogspot.com`, `vercel.app`, `gitbook.io`, `netlify.app`, `workers.dev`, `weebly.com`... O modelo só vê o domínio registado (ex.: `blogspot`), que é o mesmo das páginas legítimas. Para o modelo, `facebooklogin239[.]blogspot[.]com` é igual a `blogspot[.]com`. |
| IDN em Unicode | 5 | 6 % | `pаypal[.]com` com "а" cirílico. Escrito em Unicode, o modelo trata as letras cirílicas como letras normais e o domínio parece limpo. **Os mesmos 6 domínios em punycode (`xn--pypal-4ve[.]com`) foram todos apanhados (6/6)**: o resultado depende da forma como o domínio está escrito. |
| Marca verdadeira com outro TLD | 4 | 5 % | `roblox[.]com[.]gr`, `roblox[.]com[.]pt`: o domínio é exatamente o nome da marca; o modelo não sabe qual é o TLD oficial. |
| Domínio "limpo" | 4 | 5 % | Domínios curtos, sem hífens, sem dígitos e com TLD comum (ex.: `whf[.]bz`, `xelasiz[.]at`). Não há sinais no domínio. |
| Homóglifo | 3 | 4 % | `rnicrosoft`, `arnazon`, `netfIix`: trocas de letras parecidas (rn/m, I/l) não mudam comprimento, hífens, dígitos nem TLD. Os homóglifos com dígitos (`paypa1`, `g00gle`) foram apanhados. |
| Encurtador | 3 | 4 % | `bit[.]ly`, `tinyurl[.]com`, `cutt[.]ly`: o destino real está escondido e o REQ06 impede abrir o URL. |

## O que funcionou

- **`@` no URL (6/6)** e **subdomínios enganadores (10/10)**: o domínio real, depois do `@` ou no fim do host (ex.: `secure-account[.]ru`, `office365-update[.]net`), tem hífens ou um TLD abusado.
- **Punycode (6/6)**: o texto `xn--...` tem dígitos e hífens, por isso parece suspeito.
- **Legítimos com caminho (59/61)**: o modelo já não marca como phishing um URL só por ter caminho (decisão de usar apenas o domínio).

Falsos positivos: `sns24[.]gov[.]pt` e `cp[.]pt`. São domínios muito curtos ou com dígitos e com sufixo composto, parecidos com o phishing do PhiUSIIL.

**Com a lista de domínios de confiança (TAR12)**, 45 dos 183 URLs são decididos pela lista e não pelo modelo (campo `origem` do `predict()`). O `sns24[.]gov[.]pt` deixa de ser falso positivo; o `cp[.]pt` continua, porque saiu da lista na verificação dos domínios. Resultado da app: precisão 97,6 %, recall 33,6 % (igual), F1 50,0 %. Nenhum phishing do conjunto é decidido pela lista. Todos os números desta análise são **só do modelo**.

## Conclusões e propostas

1. O principal ponto cego é o **alojamento gratuito**: 77 % dos falsos negativos. Sem os URLs alojados em plataformas (63 de phishing, dos quais só 1 foi detetado, em `square[.]site`), o recall externo seria 68 % (40 de 59).
2. Proposta para a v1.0: incluir o **subdomínio** nas features quando o domínio registado é uma plataforma conhecida (por exemplo, usar a lista *private* do PSL no `tldextract`, com `include_psl_private_domains=True`). Isto obriga a voltar a treinar o modelo (fora do âmbito da TAR11).
3. **Normalizar os IDN** para punycode (`host.encode("idna")`) antes de extrair as features, para o mesmo domínio ter sempre o mesmo resultado. Em alternativa ou em complemento, acrescentar ao `explain()` um aviso de "letras de outro alfabeto no domínio".
4. Acrescentar uma feature de **semelhança com marcas conhecidas** (distância de edição para `paypal`, `microsoft`...), para apanhar homóglifos sem dígitos e marcas com outro TLD.
5. Os encurtadores não podem ser resolvidos sem violar o REQ06: a app deve **avisar** que o destino é desconhecido, em vez de dizer "legítimo".
6. Limitações desta avaliação: conjunto pequeno (183 URLs), phishing de um só feed e de um só dia, casos adversariais construídos por nós, e legítimos escolhidos à mão. Os SHA-256 dos ficheiros de entrada estão na EVD05 e em `data/externo/fontes.md` para se saber exatamente que conjunto foi usado.
