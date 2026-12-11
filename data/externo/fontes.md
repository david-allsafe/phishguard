# TAR11 / TAR19 - Origem do conjunto de teste externo

Os URLs **nunca são abertos nem resolvidos** (REQ06): só são lidos como texto.

`legitimos.txt`, `adversariais.txt` e este ficheiro são versionados, para a avaliação poder ser repetida.
`phishing_openphish.txt` e `phishing_openphish_2026-12-11.txt` **não são versionados** (`.gitignore`): têm URLs de phishing reais e ativos.
Pede-o ao P5 (Tiago Vidal) e confirma o SHA-256 abaixo antes de o usar.

| Ficheiro | Classe | Origem | Data de recolha | SHA-256 | Notas |
|---|---|---|---|---|---|
| `legitimos.txt` | legítimo (0) | Páginas internas de sites muito populares (critério da lista Tranco, https://tranco-list.eu) e de sites portugueses conhecidos, escolhidas e escritas à mão; não confirmadas uma a uma na lista | 2026-12-09 | `1129ec80b1f8cbb867b379ca9c37f96e5bc698559afaf9c2ab8904e6f8fb4486` | 61 URLs, todos com caminho; alguns têm palavras "suspeitas" no caminho (login, signin, account) de propósito |
| `phishing_openphish.txt` | phishing (1) | OpenPhish community feed (`https://openphish.com/feed.txt` → GitHub `openphish/public_feed`) | 2026-12-09 | `99e4a751f343a1c8fa38e67441cf27ea39831ce10d66a3e97fd2e87a65f3c5a9` | 78 URLs: primeiras 80 linhas do feed, retiradas 2 com endereço de email no URL. Não versionado |
| `phishing_openphish_2026-12-11.txt` | phishing (1) | OpenPhish community feed, recolha nova para a TAR19 (mesma origem e mesmo método) | 2026-12-11 | `c5dd547f793bf4f3f1ad187226296ab7b34075494eb3e56ffe6d49f7b361a39b` | 80 URLs: primeiras 80 linhas do feed (300 no total); nenhuma tinha endereço de email. Não versionado |
| `adversariais.txt` | phishing (1) | Construídos à mão (P5) | 2026-12-09 | `899843de811591cde5e1550ceaa26f6a75095762fb63516a50a53a8255b3c3b1` | 44 URLs: homóglifos, punycode (homógrafos cirílicos gerados com `str.encode("idna")`), os mesmos IDN em Unicode, encurtadores (códigos inventados), `@` no URL, subdomínios enganadores |

SHA-256 com os fins de linha normalizados para LF (desde a TAR19), para dar o mesmo valor em qualquer computador: o Git no Windows pode escrever estes ficheiros com CRLF. O conteúdo do `adversariais.txt` não mudou; o valor antigo da EVD05 (`6ae2c7b4…8a20`) era o do ficheiro com CRLF.

Sobreposição com o PhiUSIIL: se `data/PhiUSIIL_Phishing_URL_Dataset.csv` existir (SHA-256 no README), o script compara os domínios registados do conjunto externo com os do PhiUSIIL e mostra as métricas só com os domínios novos (EVD05, secção "Sobreposição com o PhiUSIIL").

Formato dos ficheiros: um URL por linha; linhas começadas por `#` são comentários; `## nome` define a categoria das linhas seguintes.

Para correr a avaliação:

```
python -m src.avaliar_externo
```

Para a comparação v0.1 vs v1.0 da TAR19 (EVD22):

```
python -m src.evidencia_tar19 --feed-novo data/externo/phishing_openphish_2026-12-11.txt
```

Sem `phishing_openphish.txt`, o script avalia só os legítimos e os adversariais (105 URLs) e os resultados são diferentes dos da EVD05.
