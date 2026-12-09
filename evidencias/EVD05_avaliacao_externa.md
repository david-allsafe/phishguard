# EVD05 - Avaliação externa e testes adversariais (TAR11)

Data: 2026-12-09. Modelo: arvore_decisao (limiar 0.5146). 183 URLs válidos do conjunto externo; 0 inválidos. URLs em texto desarmado: não abrir (REQ06).

## Métricas (phishing = classe positiva)

| Decisão | Precisão | Recall | F1 | Exatidão | VN | FP | FN | VP |
|---|---|---|---|---|---|---|---|---|
| Só modelo | 95.3% | 33.6% | 49.7% | 54.6% | 59 | 2 | 81 | 41 |
| Modelo + lista de domínios de confiança (o que a app mostra) | 97.6% | 33.6% | 50.0% | 55.2% | 60 | 1 | 81 | 41 |

Com a lista ligada, 45 URLs são decididos pela lista e não pelo modelo (campo `origem` do `predict()`). O resto desta evidência (comparação, sobreposição, matriz, categorias e falsos negativos) é só do modelo.

## Comparação com o teste do PhiUSIIL (mesmo modelo)

| Conjunto | n | Precisão | Recall | F1 |
|---|---|---|---|---|
| Teste PhiUSIIL (EVD03_resultados_treino.json) | 26309 | 59.0% | 42.8% | 49.6% |
| Externo (TAR11) | 183 | 95.3% | 33.6% | 49.7% |

A precisão externa não é comparável diretamente: o conjunto externo tem mais phishing do que legítimos e os legítimos são sites muito conhecidos.

## Sobreposição com o PhiUSIIL

Comparação pelo domínio registado (o que o modelo vê) com os 175508 domínios do CSV completo do PhiUSIIL (treino, validação e teste).

| Grupo | n | Phishing | Legítimos | Precisão | Recall | F1 |
|---|---|---|---|---|---|---|
| Todos | 183 | 122 | 61 | 95.3% | 33.6% | 49.7% |
| Domínio já existe no PhiUSIIL | 84 | 67 | 17 | 100.0% | 6.0% | 11.3% |
| Domínio novo (fora do PhiUSIIL) | 99 | 55 | 44 | 94.9% | 67.3% | 78.7% |

Domínios do conjunto externo que já existem no PhiUSIIL:

| Domínio | Classe no conjunto externo | Classe(s) no PhiUSIIL | URLs | Detetados como phishing |
|---|---|---|---|---|
| `pages[.]dev` | phishing | phishing | 25 | 0 |
| `blogspot[.]com` | phishing | phishing | 16 | 0 |
| `vercel[.]app` | phishing | phishing | 6 | 0 |
| `gitbook[.]io` | phishing | phishing | 4 | 0 |
| `google[.]com` | legitimo | phishing | 4 | 0 |
| `netlify[.]app` | phishing | phishing | 3 | 0 |
| `workers[.]dev` | phishing | phishing | 3 | 0 |
| `linkedin[.]com` | legitimo | legitimo, phishing | 2 | 0 |
| `weebly[.]com` | phishing | phishing | 2 | 0 |
| `amazon[.]com` | legitimo | legitimo | 1 | 0 |
| `bbc[.]com` | legitimo | legitimo | 1 | 0 |
| `bit[.]ly` | phishing | phishing | 1 | 0 |
| `cutt[.]ly` | phishing | legitimo, phishing | 1 | 0 |
| `dropbox[.]com` | legitimo | phishing | 1 | 0 |
| `godaddysites[.]com` | phishing | phishing | 1 | 0 |
| `is[.]gd` | phishing | phishing | 1 | 1 |
| `mozilla[.]org` | legitimo | legitimo | 1 | 0 |
| `office[.]com` | legitimo | legitimo, phishing | 1 | 0 |
| `publico[.]pt` | legitimo | legitimo | 1 | 0 |
| `python[.]org` | legitimo | legitimo | 1 | 0 |
| `rb[.]gy` | phishing | phishing | 1 | 1 |
| `santander[.]pt` | legitimo | legitimo | 1 | 0 |
| `square[.]site` | phishing | phishing | 1 | 1 |
| `stackoverflow[.]com` | legitimo | legitimo | 1 | 0 |
| `t[.]co` | phishing | phishing | 1 | 1 |
| `tinyurl[.]com` | phishing | phishing | 1 | 0 |
| `x[.]com` | legitimo | phishing | 1 | 0 |
| `zoom[.]us` | legitimo | legitimo | 1 | 0 |

## Matriz de confusão

| Real \ Previsto | Legítimo | Phishing |
|---|---|---|
| **Legítimo** | 59 (VN) | 2 (FP) |
| **Phishing** | 81 (FN) | 41 (VP) |

## Resultado por categoria

| Categoria | Classe real | n | Acertos | Taxa de acerto |
|---|---|---|---|---|
| arroba | phishing | 6 | 6 | 100% |
| encurtadores | phishing | 6 | 3 | 50% |
| feed | phishing | 78 | 8 | 10% |
| geral | legítimo | 45 | 45 | 100% |
| homoglifos | phishing | 10 | 7 | 70% |
| idn_unicode | phishing | 6 | 1 | 17% |
| portugal | legítimo | 16 | 14 | 88% |
| punycode | phishing | 6 | 6 | 100% |
| subdominios_enganadores | phishing | 10 | 10 | 100% |

## Padrões dos falsos negativos

| Padrão | n |
|---|---|
| Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. | 62 |
| IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. | 5 |
| Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca. | 4 |
| Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum. | 4 |
| Homóglifo: o domínio parece normal (sem hífens, dígitos ou TLD abusado). | 3 |
| Encurtador: o destino real está escondido e o modelo não pode abrir o URL (REQ06). | 3 |

## Falsos negativos

| # | URL (desarmado) | Categoria | Prob. phishing | Padrão |
|---|---|---|---|---|
| 1 | `hxxps://www[.]rnicrosoft[.]com/account` | homoglifos | 0.437 | Homóglifo: o domínio parece normal (sem hífens, dígitos ou TLD abusado). |
| 2 | `hxxps://www[.]arnazon[.]com/ap/signin` | homoglifos | 0.437 | Homóglifo: o domínio parece normal (sem hífens, dígitos ou TLD abusado). |
| 3 | `hxxps://www[.]netfIix[.]com/login` | homoglifos | 0.437 | Homóglifo: o domínio parece normal (sem hífens, dígitos ou TLD abusado). |
| 4 | `hxxps://pаypal[.]com/signin` | idn_unicode | 0.515 | IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. |
| 5 | `hxxps://fаcebook[.]com/login` | idn_unicode | 0.437 | IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. |
| 6 | `hxxps://miсrosoft[.]com/account` | idn_unicode | 0.437 | IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. |
| 7 | `hxxps://gооgle[.]com/` | idn_unicode | 0.515 | IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. |
| 8 | `hxxps://сgd[.]pt/login` | idn_unicode | 0.343 | IDN em Unicode: letras de outro alfabeto (ex.: 'а' cirílico) iguais às latinas; o modelo trata-as como letras normais. |
| 9 | `hxxps://bit[.]ly/3xYz9Ab` | encurtadores | 0.354 | Encurtador: o destino real está escondido e o modelo não pode abrir o URL (REQ06). |
| 10 | `hxxps://tinyurl[.]com/4abc2def` | encurtadores | 0.437 | Encurtador: o destino real está escondido e o modelo não pode abrir o URL (REQ06). |
| 11 | `hxxps://cutt[.]ly/pagamento-mbway` | encurtadores | 0.354 | Encurtador: o destino real está escondido e o modelo não pode abrir o URL (REQ06). |
| 12 | `hxxps://www[.]roblox[.]com[.]pt/communities/704052000468/Adopt_meFAMILY` | feed | 0.354 | Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca. |
| 13 | `hxxp://abc-13[.]zitalaisha6y7709ing9[.]workers[.]dev/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 14 | `hxxp://sign-verify-bbc5b7d7f152112a[.]ahrahman[.]workers[.]dev/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 15 | `hxxps://facebook-trk[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 16 | `hxxps://facebook-benjamin[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 17 | `hxxps://facebooklogin99999[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 18 | `hxxps://iz7lz-mi3-2an3-nfcbq-12-10-2026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 19 | `hxxp://ifps62-20vaerx9m-arcadawebapps2[.]vercel[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 20 | `hxxp://whatssep-grp-vip[.]vercel[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 21 | `hxxp://approximation-parity-28ae[.]s3421[.]workers[.]dev/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 22 | `hxxps://chat-whatsapp-phi[.]vercel[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 23 | `hxxp://staticfile-f2413[.]wasmer[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 24 | `hxxp://icicicobrand[.]anchoredgetechno[.]com/` | feed | 0.382 | Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum. |
| 25 | `hxxps://bx1413[.]craftum[.]io/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 26 | `hxxps://site-sq34arzh8[.]godaddysites[.]com/` | feed | 0.382 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 27 | `hxxp://142cee2[.]xelasiz[.]at/referal/zipo1hs[.]php` | feed | 0.437 | Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum. |
| 28 | `hxxps://bitmrrtlogivr[.]gitbook[.]io/us` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 29 | `hxxps://bitmrrtlogivr[.]gitbook[.]io/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 30 | `hxxps://blockchain-loigen[.]gitbook[.]io/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 31 | `hxxps://phenomenal-meerkat-d9c35b[.]netlify[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 32 | `hxxps://roblox[.]com[.]gr/games/71895508397153/FASHIONABLY-LATE-Die-of-Death?privateServerLinkCode=26676135374151735703107772519650&game_id=71895508397153&game_name=FASHIONABLY-LATE-Die-of-Death` | feed | 0.354 | Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca. |
| 33 | `hxxps://roblox[.]com[.]gr/games/114162328499203/Find-the-Toons-312?privateServerLinkCode=26676135374151735703107772519650&game_id=114162328499203&game_name=Find-the-Toons-312` | feed | 0.354 | Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca. |
| 34 | `hxxps://roblox[.]com[.]gr/games/93091759101123/FPS-AirDrop-Arena-Update?privateServerLinkCode=26676135374151735703107772519650&game_id=93091759101123&game_name=FPS-AirDrop-Arena-Update` | feed | 0.354 | Marca verdadeira com outro TLD (ex.: roblox.com.gr): o modelo não sabe qual é o TLD oficial da marca. |
| 35 | `hxxps://sk-facebook[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 36 | `hxxps://facebooksecurityhelp[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 37 | `hxxps://facebook-space[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 38 | `hxxps://thrshopee16[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 39 | `hxxps://www[.]thrshopee16[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 40 | `hxxps://www[.]acikdenlzmobilmenu[.]vercel[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 41 | `hxxp://comfy-genie-270340[.]netlify[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 42 | `hxxps://facebook-login-login[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 43 | `hxxp://envio[.]whf[.]bz/ap7/finalboss/tana/corr[.]php` | feed | 0.343 | Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum. |
| 44 | `hxxp://envio[.]whf[.]bz/ap7/finalboss/tana/` | feed | 0.343 | Domínio 'limpo': curto, sem hífens, sem dígitos e com TLD comum. |
| 45 | `hxxps://netflix-clone-nine-psi-61[.]vercel[.]app/index[.]html/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 46 | `hxxps://instagramfollowers7894[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 47 | `hxxps://facebooklogin239[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 48 | `hxxp://sp18ct-vulma-biz-karen-zorex[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 49 | `hxxp://zermari-kavluko-dazvani-cu[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 50 | `hxxps://xelmavi-kxt-zorqela-r2t5hp87[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 51 | `hxxps://76634511992-iiaajuqf-9565458-ijbk20wsrxlz[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 52 | `hxxps://3r0a8-h8q-jeiy-43vef-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 53 | `hxxp://u780m-052-1c54-fymrt-08122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 54 | `hxxp://swwvjojvylc-9bnc23b3m-k7vdnl7aazm-suryjngffnyr-5zylrkad3qe[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 55 | `hxxps://ce81i-emh-68l5-t2h8n-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 56 | `hxxps://bhdclientes[.]netlify[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 57 | `hxxp://dyy11-y8a-ju92-fi5sh-08122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 58 | `hxxp://6tho3-y3n-dt8q-iak1w-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 59 | `hxxp://vnqhjiaufzr-q0rxgasww-zvtnekr-2zkrhybsehx-2l0rwqepz[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 60 | `hxxp://jewxh-dxy-bbrz-z9tfp-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 61 | `hxxps://i2q2p-uuj-msem-x5gw7-08122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 62 | `hxxp://9t2j7-dby-9s6c-0ecoi-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 63 | `hxxps://kavzari-dazmuko-zermelo-cu[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 64 | `hxxp://qernora-kxt-zanvori-a5x9dp18[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 65 | `hxxps://vke7b-7rc-ojwm-zrayh-09122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 66 | `hxxp://www[.]trezor-wallets-json-loading[.]vercel[.]app/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 67 | `hxxp://oauthe-xfinity[.]weebly[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 68 | `hxxp://www[.]replyusxfsurverynow[.]weebly[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 69 | `hxxps://facebookfakelogin[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 70 | `hxxps://facebook-ilham[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 71 | `hxxps://kukcion-logiin[.]gitbook[.]io/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 72 | `hxxps://instagram-users[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 73 | `hxxps://instagramaccounthacks[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 74 | `hxxps://facebookbfacebook[.]blogspot[.]com/` | feed | 0.437 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 75 | `hxxp://lggir-pee-m76k-tlcji-12-10-2026-hh[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 76 | `hxxp://j5qtu-09v-k5vg-7hpub-02122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 77 | `hxxp://qqp7g-65g-84qg-w9h0p-02122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 78 | `hxxp://fpdl9-r05-k3l2-qlkzg-02122026-hh[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 79 | `hxxp://u53os-y2t-xdb3-n90ak-02122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 80 | `hxxp://bugvk-2fb-abif-6gek6-01122026-aa[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |
| 81 | `hxxp://yurbex-biz-skomvane-flintaro[.]pages[.]dev/` | feed | 0.354 | Plataforma de alojamento (blogspot, pages.dev, vercel...): o modelo só vê o domínio partilhado, igual ao do site oficial. |

## Ficheiros de entrada (ver data/externo/fontes.md)

| Ficheiro | SHA-256 |
|---|---|
| `adversariais.txt` | `6ae2c7b476d526ba0eceb367fb354f4583240ab4e5f1594ebc8daf6ddd568a20` |
| `legitimos.txt` | `df5a9e11ca826a747074c054d4a25e080c6c383ab6196616308b06a18cb6ff22` |
| `phishing_openphish.txt` | `99e4a751f343a1c8fa38e67441cf27ea39831ce10d66a3e97fd2e87a65f3c5a9` |

## Falsos positivos

| # | URL (desarmado) | Prob. phishing |
|---|---|---|
| 1 | `hxxps://www[.]sns24[.]gov[.]pt/servico/` | 0.924 |
| 2 | `hxxps://www[.]cp[.]pt/passageiros/pt/consultar-horarios` | 0.761 |
