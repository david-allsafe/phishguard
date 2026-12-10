# EVD19 — Revisão das características da TAR16

Foram calculados os sinais explicativos e a distância do modelo para 175 dos 183 endereços da [EVD05](EVD05_avaliacao_externa.md), incluindo todos os erros publicados. Dos 81 falsos negativos, 62 têm subdomínio de alojamento e 5 têm mistura de alfabetos no mesmo rótulo.

Cada linha descreve o nome do servidor. Um valor 1 em «IDN» ou uma distância de 0 a uma marca também podem ocorrer num endereço legítimo. A medição do efeito destes sinais no recall e na precisão exige treino e avaliação posteriores.

## Contagens por classe e decisão da revisão

Foi adotada a opção (a) do pedido de revisão. Os seis sinais de alojamento e IDN passam para as explicações. O modelo recebe as 11 características originais e a distância às marcas calculada apenas no domínio registado. A normalização para punycode também fica na extração dos sinais explicativos, evitando alterar os comprimentos e as contagens de hífens das 11 colunas antigas.

A mesma URL e o mesmo domínio têm a seleção e o agrupamento da v0.1. Na TAR17 devem usar-se os mesmos índices de treino, validação e teste para ambos os modelos, além do conjunto externo. A comparação deve ser recalculada.

### Versão inicial do PR, commit 2e0c01f

190794 linhas após preparação do CSV.

| Sinal maior que zero | Legítimos (131996) | Phishing (58798) |
|---|---:|---:|
| `has_hosting_subdomain` | 0 | 15419 |
| `hosting_subdomain_length` | 0 | 15419 |
| `hosting_subdomain_num_digits` | 0 | 10529 |
| `hosting_subdomain_has_suspicious_word` | 0 | 1192 |
| `has_idn` | 0 | 111 |
| `mixed_script` | 0 | 1 |

### Versão corrigida, agrupada por domínio registado

175388 linhas após preparação do CSV.

| Sinal maior que zero | Legítimos (131996) | Phishing (43392) |
|---|---:|---:|
| `has_hosting_subdomain` | 0 | 13 |
| `hosting_subdomain_length` | 0 | 13 |
| `hosting_subdomain_num_digits` | 0 | 5 |
| `hosting_subdomain_has_suspicious_word` | 0 | 3 |
| `has_idn` | 0 | 110 |
| `mixed_script` | 0 | 1 |

A distância às marcas usada pelo modelo também foi contada por classe.

| Medida | Legítimos | Phishing |
|---|---:|---:|
| Distância mínima | 0 | -1 |
| Distância máxima | 37 | 54 |
| Distância igual a zero | 8 | 10 |

Há coincidências com marcas em ambas as classes. Estes totais permitem inspecionar a cobertura, mas a capacidade de generalização terá de ser medida na TAR17/TAR19.

As contagens antes da correção foram reproduzidas a partir do commit 2e0c01f. As contagens corrigidas são reproduzidas com `python -m src.evidencia_tar16 --dataset data/PhiUSIIL_Phishing_URL_Dataset.csv`. A assinatura do CSV consta de [EVD19_distribuicao_phiusiil.json](EVD19_distribuicao_phiusiil.json).


## Como ler as colunas

| Coluna | Característica | Valor |
|---|---|---|
| Aloj. | `has_hosting_subdomain` | 1 se há um subdomínio de cliente numa plataforma conhecida. |
| Comp. | `hosting_subdomain_length` | Comprimento desse subdomínio, em caracteres ASCII, incluindo pontos internos. |
| Díg. | `hosting_subdomain_num_digits` | Número de dígitos nesse subdomínio. |
| Palavra | `hosting_subdomain_has_suspicious_word` | 1 se contém uma palavra da lista de risco. |
| IDN | `has_idn` | 1 se o nome considerado contém um rótulo internacionalizado válido. |
| Mistura | `mixed_script` | 1 se há letras de mais de um sistema de escrita no mesmo rótulo. |
| Dist. | `brand_edit_distance` | Menor distância de Levenshtein à lista de marcas. 0 indica coincidência e −1 indica que não há nome para comparar. Este valor descritivo inclui o subdomínio de alojamento. |
| Dist. modelo | `brand_edit_distance` em `extract_features` | Distância apenas ao nome do domínio registado, na representação original da v0.1. |

## Falsos negativos e falsos positivos

FN e FP seguem a ordem das duas listas no [JSON da EVD05](EVD05_avaliacao_externa.json). Os identificadores permitem localizar a amostra sem publicar os endereços nesta tabela.

| Caso | Categoria na EVD05 | Aloj. | Comp. | Díg. | Palavra | IDN | Mistura | Dist. | Dist. modelo |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| FN01 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| FN02 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| FN03 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| FN04 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 1 |
| FN05 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 1 |
| FN06 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 1 |
| FN07 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| FN08 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 1 |
| FN09 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| FN10 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| FN11 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| FN12 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| FN13 | feed | 1 | 27 | 8 | 0 | 0 | 0 | 5 | 5 |
| FN14 | feed | 1 | 37 | 9 | 1 | 0 | 0 | 5 | 5 |
| FN15 | feed | 1 | 12 | 0 | 0 | 0 | 0 | 4 | 6 |
| FN16 | feed | 1 | 17 | 0 | 0 | 0 | 0 | 9 | 6 |
| FN17 | feed | 1 | 18 | 5 | 1 | 0 | 0 | 10 | 6 |
| FN18 | feed | 1 | 34 | 12 | 0 | 0 | 0 | 30 | 4 |
| FN19 | feed | 1 | 31 | 6 | 0 | 0 | 0 | 26 | 4 |
| FN20 | feed | 1 | 16 | 0 | 0 | 0 | 0 | 13 | 4 |
| FN21 | feed | 1 | 31 | 6 | 0 | 0 | 0 | 5 | 5 |
| FN22 | feed | 1 | 17 | 0 | 0 | 0 | 0 | 14 | 4 |
| FN23 | feed | 1 | 16 | 4 | 0 | 0 | 0 | 13 | 4 |
| FN24 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 12 |
| FN25 | feed | 1 | 6 | 4 | 0 | 0 | 0 | 6 | 5 |
| FN26 | feed | 1 | 14 | 3 | 0 | 0 | 0 | 12 | 9 |
| FN27 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| FN28 | feed | 1 | 13 | 0 | 0 | 0 | 0 | 9 | 4 |
| FN29 | feed | 1 | 13 | 0 | 0 | 0 | 0 | 9 | 4 |
| FN30 | feed | 1 | 17 | 0 | 0 | 0 | 0 | 13 | 4 |
| FN31 | feed | 1 | 25 | 3 | 0 | 0 | 0 | 21 | 3 |
| FN32 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| FN33 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| FN34 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| FN35 | feed | 1 | 11 | 0 | 0 | 0 | 0 | 3 | 6 |
| FN36 | feed | 1 | 20 | 0 | 0 | 0 | 0 | 12 | 6 |
| FN37 | feed | 1 | 14 | 0 | 0 | 0 | 0 | 6 | 6 |
| FN38 | feed | 1 | 11 | 2 | 0 | 0 | 0 | 8 | 6 |
| FN39 | feed | 1 | 11 | 2 | 0 | 0 | 0 | 8 | 6 |
| FN40 | feed | 1 | 18 | 0 | 0 | 0 | 0 | 13 | 4 |
| FN41 | feed | 1 | 18 | 6 | 0 | 0 | 0 | 15 | 3 |
| FN42 | feed | 1 | 20 | 0 | 1 | 0 | 0 | 12 | 6 |
| FN43 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| FN44 | feed | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| FN45 | feed | 1 | 25 | 2 | 0 | 0 | 0 | 18 | 4 |
| FN46 | feed | 1 | 22 | 4 | 0 | 0 | 0 | 18 | 6 |
| FN47 | feed | 1 | 16 | 3 | 1 | 0 | 0 | 8 | 6 |
| FN48 | feed | 1 | 28 | 2 | 0 | 0 | 0 | 22 | 4 |
| FN49 | feed | 1 | 26 | 0 | 0 | 0 | 0 | 21 | 4 |
| FN50 | feed | 1 | 28 | 4 | 0 | 0 | 0 | 24 | 4 |
| FN51 | feed | 1 | 41 | 20 | 0 | 0 | 0 | 38 | 4 |
| FN52 | feed | 1 | 32 | 14 | 0 | 0 | 0 | 29 | 4 |
| FN53 | feed | 1 | 32 | 17 | 0 | 0 | 0 | 29 | 4 |
| FN54 | feed | 1 | 58 | 8 | 0 | 0 | 0 | 53 | 4 |
| FN55 | feed | 1 | 32 | 15 | 0 | 0 | 0 | 28 | 4 |
| FN56 | feed | 1 | 11 | 0 | 0 | 0 | 0 | 8 | 3 |
| FN57 | feed | 1 | 32 | 14 | 0 | 0 | 0 | 29 | 4 |
| FN58 | feed | 1 | 32 | 13 | 0 | 0 | 0 | 29 | 4 |
| FN59 | feed | 1 | 51 | 4 | 0 | 0 | 0 | 46 | 4 |
| FN60 | feed | 1 | 32 | 9 | 0 | 0 | 0 | 28 | 4 |
| FN61 | feed | 1 | 32 | 12 | 0 | 0 | 0 | 28 | 4 |
| FN62 | feed | 1 | 32 | 14 | 0 | 0 | 0 | 29 | 4 |
| FN63 | feed | 1 | 26 | 0 | 0 | 0 | 0 | 22 | 4 |
| FN64 | feed | 1 | 28 | 4 | 0 | 0 | 0 | 23 | 4 |
| FN65 | feed | 1 | 32 | 10 | 0 | 0 | 0 | 28 | 4 |
| FN66 | feed | 1 | 27 | 0 | 1 | 0 | 0 | 21 | 4 |
| FN67 | feed | 1 | 14 | 0 | 1 | 0 | 0 | 11 | 5 |
| FN68 | feed | 1 | 19 | 0 | 0 | 0 | 0 | 15 | 5 |
| FN69 | feed | 1 | 17 | 0 | 1 | 0 | 0 | 9 | 6 |
| FN70 | feed | 1 | 14 | 0 | 0 | 0 | 0 | 6 | 6 |
| FN71 | feed | 1 | 14 | 0 | 0 | 0 | 0 | 11 | 4 |
| FN72 | feed | 1 | 15 | 0 | 0 | 0 | 0 | 12 | 6 |
| FN73 | feed | 1 | 21 | 0 | 1 | 0 | 0 | 16 | 6 |
| FN74 | feed | 1 | 17 | 0 | 0 | 0 | 0 | 9 | 6 |
| FN75 | feed | 1 | 34 | 10 | 0 | 0 | 0 | 31 | 4 |
| FN76 | feed | 1 | 32 | 13 | 0 | 0 | 0 | 29 | 4 |
| FN77 | feed | 1 | 32 | 15 | 0 | 0 | 0 | 29 | 4 |
| FN78 | feed | 1 | 32 | 13 | 0 | 0 | 0 | 30 | 4 |
| FN79 | feed | 1 | 32 | 14 | 0 | 0 | 0 | 29 | 4 |
| FN80 | feed | 1 | 32 | 11 | 0 | 0 | 0 | 29 | 4 |
| FN81 | feed | 1 | 28 | 0 | 0 | 0 | 0 | 23 | 4 |
| FP01 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| FP02 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |

## Restantes exemplos disponíveis

A e L indicam a posição do URL nos ficheiros versionados [adversariais.txt](../data/externo/adversariais.txt) e [legitimos.txt](../data/externo/legitimos.txt). A numeração começa em 1 e ignora comentários e linhas em branco. Cada URL consta da tabela uma única vez.

| Caso | Categoria na EVD05 | Aloj. | Comp. | Díg. | Palavra | IDN | Mistura | Dist. | Dist. modelo |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A01 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| A03 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| A05 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| A06 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| A08 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| A09 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| A10 | homoglifos | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| A11 | punycode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 9 |
| A12 | punycode | 0 | 0 | 0 | 0 | 1 | 0 | 5 | 12 |
| A13 | punycode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 9 |
| A14 | punycode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 9 |
| A15 | punycode | 0 | 0 | 0 | 0 | 1 | 1 | 2 | 10 |
| A16 | punycode | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 8 |
| A18 | idn_unicode | 0 | 0 | 0 | 0 | 1 | 0 | 5 | 5 |
| A25 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| A26 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| A28 | encurtadores | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| A29 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| A30 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| A31 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | -1 | -1 |
| A32 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| A33 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| A34 | arroba | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| A35 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| A36 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| A37 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| A38 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 13 | 13 |
| A39 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 9 |
| A40 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 14 | 14 |
| A41 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 15 | 15 |
| A42 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 9 |
| A43 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 10 |
| A44 | subdominios_enganadores | 0 | 0 | 0 | 0 | 0 | 0 | 11 | 11 |
| L01 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L02 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L03 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L04 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L05 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L06 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 8 |
| L07 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 8 |
| L08 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L09 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L10 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L11 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 9 |
| L12 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |
| L13 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L14 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L15 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L16 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L17 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L18 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L19 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L20 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L21 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L22 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L23 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L24 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L25 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L26 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L27 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L28 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| L29 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| L30 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L31 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L32 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L33 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |
| L34 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| L35 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| L36 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L37 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| L38 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| L39 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |
| L40 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L41 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 9 |
| L42 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L43 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| L44 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L45 | geral | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L46 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L47 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |
| L48 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L49 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L50 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L51 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 7 |
| L52 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L53 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 13 | 13 |
| L55 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| L56 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |
| L57 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 3 |
| L58 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 5 |
| L59 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 6 |
| L61 | portugal | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 4 |

## Reprodução

Na raiz do projeto, executar `python -m src.evidencia_tar16`. O comando verifica as assinaturas das fontes locais, lê os endereços como texto e escreve este ficheiro. O modelo e o treino não são usados.

Os 8 exemplos em falta pertencem ao ficheiro privado de OpenPhish e não constam do JSON. Quem tiver a cópia original pode incluir esses casos com `python -m src.evidencia_tar16 --feed data/externo/phishing_openphish.txt`. O ficheiro tem de corresponder ao SHA-256 registado na EVD05.
