# TAR11 - Origem do conjunto de teste externo

Os URLs **nunca são abertos nem resolvidos** (REQ06): só são lidos como texto.

`legitimos.txt`, `adversariais.txt` e este ficheiro são versionados, para a avaliação poder ser repetida.
`phishing_openphish.txt` **não é versionado** (`.gitignore`): tem URLs de phishing reais e ativos.
Pede-o ao P5 (Tiago Vidal) e confirma o SHA-256 abaixo antes de o usar.

| Ficheiro | Classe | Origem | Data de recolha | SHA-256 | Notas |
|---|---|---|---|---|---|
| `legitimos.txt` | legítimo (0) | Páginas internas de sites muito populares (critério da lista Tranco, https://tranco-list.eu) e de sites portugueses conhecidos, escolhidas e escritas à mão; não confirmadas uma a uma na lista | 2026-12-09 | `1129ec80b1f8cbb867b379ca9c37f96e5bc698559afaf9c2ab8904e6f8fb4486` | 61 URLs, todos com caminho; alguns têm palavras "suspeitas" no caminho (login, signin, account) de propósito |
| `phishing_openphish.txt` | phishing (1) | OpenPhish community feed (`https://openphish.com/feed.txt` → GitHub `openphish/public_feed`) | 2026-12-09 | `99e4a751f343a1c8fa38e67441cf27ea39831ce10d66a3e97fd2e87a65f3c5a9` | 78 URLs: primeiras 80 linhas do feed, retiradas 2 com endereço de email no URL. Não versionado |
| `adversariais.txt` | phishing (1) | Construídos à mão (P5) | 2026-12-09 | `6ae2c7b476d526ba0eceb367fb354f4583240ab4e5f1594ebc8daf6ddd568a20` | 44 URLs: homóglifos, punycode (homógrafos cirílicos gerados com `str.encode("idna")`), os mesmos IDN em Unicode, encurtadores (códigos inventados), `@` no URL, subdomínios enganadores |

Sobreposição com o PhiUSIIL: se `data/PhiUSIIL_Phishing_URL_Dataset.csv` existir (SHA-256 no README), o script compara os domínios registados do conjunto externo com os do PhiUSIIL e mostra as métricas só com os domínios novos (EVD05, secção "Sobreposição com o PhiUSIIL").

Formato dos ficheiros: um URL por linha; linhas começadas por `#` são comentários; `## nome` define a categoria das linhas seguintes.

Para correr a avaliação:

```
python -m src.avaliar_externo
```

Sem `phishing_openphish.txt`, o script avalia só os legítimos e os adversariais (105 URLs) e os resultados são diferentes dos da EVD05.
