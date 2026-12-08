# EVD14 - Amostra de falsos negativos do modelo v0.1 (teste)

3724 domínios de phishing do teste foram classificados como legítimos (limiar 0.5146). Amostra aleatória de 20 (semente 42). Domínios em texto, sem ligação: não abrir.

| # | Domínio | Prob. phishing | Compr. | Hífens | Dígitos | TLD abusado | Palavra suspeita |
|---|---|---|---|---|---|---|---|
| 1 | `salamanderfire[.]co.uk` | 0.119 | 14 | 0 | 0 | não | não |
| 2 | `rsk[.]co.tz` | 0.206 | 3 | 0 | 0 | não | não |
| 3 | `babsecurity[.]co.ke` | 0.249 | 11 | 0 | 0 | não | não |
| 4 | `letstalkaboutit[.]com.ng` | 0.354 | 15 | 0 | 0 | não | não |
| 5 | `miraclinkcrm[.]com` | 0.382 | 12 | 0 | 0 | não | não |
| 6 | `getenjoyment[.]net` | 0.382 | 12 | 0 | 0 | não | não |
| 7 | `appnexusmutual[.]com` | 0.382 | 14 | 0 | 0 | não | não |
| 8 | `empaquestransparentes[.]com` | 0.382 | 21 | 0 | 0 | não | não |
| 9 | `nogiledeneli[.]ru` | 0.382 | 12 | 0 | 0 | não | não |
| 10 | `yakuplucilingir[.]com` | 0.382 | 15 | 0 | 0 | não | não |
| 11 | `autorepuestosdml[.]com` | 0.382 | 16 | 0 | 0 | não | não |
| 12 | `goitsoluciones[.]com` | 0.382 | 14 | 0 | 0 | não | não |
| 13 | `worddustballprocess[.]com` | 0.382 | 19 | 0 | 0 | não | não |
| 14 | `freedomapesclub[.]com` | 0.382 | 15 | 0 | 0 | não | não |
| 15 | `metaloteka[.]eu` | 0.437 | 10 | 0 | 0 | não | não |
| 16 | `huixunzhi[.]com` | 0.437 | 9 | 0 | 0 | não | não |
| 17 | `balancview[.]org` | 0.437 | 10 | 0 | 0 | não | não |
| 18 | `dbimages[.]com` | 0.437 | 8 | 0 | 0 | não | não |
| 19 | `ninoxins[.]com` | 0.437 | 8 | 0 | 0 | não | não |
| 20 | `taobtianmb[.]com` | 0.437 | 10 | 0 | 0 | não | não |

## Perfil de todos os erros vs acertos (teste)

| Grupo | n | Compr. médio | Com hífen | Com dígitos | TLD .com | TLD abusado | Palavra suspeita | Prob. média |
|---|---|---|---|---|---|---|---|---|
| falsos negativos | 3724 | 11.0 | 2.8% | 0.3% | 59.6% | 0.1% | 0.0% | 0.397 |
| verdadeiros positivos | 2785 | 10.7 | 30.4% | 31.6% | 31.1% | 43.9% | 4.7% | 0.855 |
| verdadeiros negativos | 17866 | 10.9 | 2.6% | 0.1% | 51.7% | 0.0% | 0.1% | 0.38 |
