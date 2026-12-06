# EVD15 · Formato dos URLs e decisão D02

PhishGuard · TAR14 · Análise exploratória por classe

Ficheiro de origem: `PhiUSIIL_Phishing_URL_Dataset.csv`. SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.
A assinatura coincide com a do caderno.

## 1. Formato dos URLs

Usaram-se as colunas URL e label do CSV original, incluindo os duplicados. As percentagens usam todos os registos da respetiva classe.

| Indicador | Legítimos (1) | Phishing (0) |
|---|---:|---:|
| Registos | 134 850 | 100 945 |
| Começa por `https://www.` | 134 850 (100,00 %) | 2 449 (2,43 %) |
| Usa HTTPS | 134 850 (100,00 %) | 49 196 (48,74 %) |
| Tem caminho, incluindo uma barra final | 0 (0,00 %) | 60 427 (59,86 %) |
| Tem caminho com conteúdo, como `/login` | 0 (0,00 %) | 27 451 (27,19 %) |
| Tem apenas uma ou mais barras como caminho | 0 (0,00 %) | 32 976 (32,67 %) |
| Começa por `https://www.` e tem caminho vazio | 134 850 (100,00 %) | 627 (0,62 %) |

O prefixo é verificado sem distinguir maiúsculas de minúsculas. O caminho é a parte que se segue ao servidor e à porta, antes de `?` ou `#`. Um caminho só de barras, como `/`, conta como caminho, mas não contém um segmento.

## 2. Comprimento em caracteres

O domínio registado inclui o nome e o sufixo público, sem os subdomínios (lista local do tldextract 5.1.3, sem sufixos privados). Para comparação, apresenta-se também o nome completo do servidor (host). Os IPs e os casos sem domínio registado reconhecido só entram nas medidas de URL e host.

| Classe | Componente | Registos | Média | Mediana | Máximo |
|---|---|---:|---:|---:|---:|
| Legítimos | URL completo | 134 850 | 27,23 | 27,0 | 58 |
| Legítimos | Host | 134 850 | 19,23 | 19,0 | 50 |
| Legítimos | Domínio registado | 134 850 | 15,03 | 15,0 | 46 |
| Phishing | URL completo | 100 945 | 46,24 | 34,0 | 6 097 |
| Phishing | Host | 100 945 | 24,46 | 22,0 | 110 |
| Phishing | Domínio registado | 100 337 | 12,91 | 12,0 | 60 |

![Formato e histogramas por classe](EVD15_analise_dataset.png)

Os histogramas usam percentagens dos registos com valor em cada classe. O último intervalo agrupa todos os valores iguais ou superiores ao limite indicado. As médias e medianas usam os comprimentos exatos.

## 3. Dez TLDs mais frequentes por classe

O TLD é a última parte do sufixo público. Em `co.uk` conta-se `.uk`. Cada linha conta uma vez. As percentagens têm por base todos os URLs da classe.

### Legítimos

Excluídos da lista de TLDs: 0 IPs e 0 casos sem domínio registado reconhecido.

| TLD | Registos | % da classe |
|---|---:|---:|
| `.com` | 68 785 | 51,01 % |
| `.org` | 16 524 | 12,25 % |
| `.uk` | 6 073 | 4,50 % |
| `.net` | 3 998 | 2,96 % |
| `.de` | 3 310 | 2,45 % |
| `.au` | 2 606 | 1,93 % |
| `.jp` | 2 082 | 1,54 % |
| `.edu` | 1 856 | 1,38 % |
| `.it` | 1 669 | 1,24 % |
| `.nl` | 1 536 | 1,14 % |

### Phishing

Excluídos da lista de TLDs: 608 IPs e 0 casos sem domínio registado reconhecido.

| TLD | Registos | % da classe |
|---|---:|---:|
| `.com` | 43 780 | 43,37 % |
| `.app` | 6 368 | 6,31 % |
| `.co` | 4 964 | 4,92 % |
| `.io` | 3 769 | 3,73 % |
| `.net` | 3 099 | 3,07 % |
| `.ru` | 2 983 | 2,96 % |
| `.top` | 2 327 | 2,31 % |
| `.dev` | 2 312 | 2,29 % |
| `.org` | 2 269 | 2,25 % |
| `.site` | 1 477 | 1,46 % |

## 4. Conclusão · D02

O prefixo `https://www.` com caminho vazio surge em 100,00 % dos URLs legítimos e em 0,62 % dos de phishing. Um caminho com conteúdo surge em 0,00 % e 27,19 %, respetivamente. Nesta amostra, todos os caminhos com conteúdo estão associados a phishing. Fora dela, uma página legítima também pode ter um caminho como `/contactos`. Assim, o modelo pode aprender uma particularidade da recolha e parecer mais eficaz num teste extraído da mesma fonte. Este risco justifica a decisão D02 de calcular as características a partir do domínio registado (ou do IP) e reservar os sinais do URL completo para a explicação. A análise mostra associações. Não demonstra sobreposição entre treino e teste nem mede a capacidade de deteção. Essa avaliação exige dados independentes.

## Fonte

A. Prasad e S. Chandra (2024). [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967), UCI Machine Learning Repository. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Tabelas e gráficos calculados a partir dos dados originais.
