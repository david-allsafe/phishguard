# EVD21 - Razões nos resultados de phishing (TAR18, issue #35)

Autor: Ricardo Leite (P3). Data: 10/12/2026. Ramos: `TAR18-razoes-phishing` (PR inicial) e
`TAR18-razoes-qualquer-arvore` (revisão para o modelo da v1.0, Refs #35).
Requisito: REQ03 (TST05). Modelos: v0.1 (Árvore de Decisão, prof. 10) e v1.0 da TAR17 (prof. 12).
Os URLs foram analisados só como texto: nenhum foi aberto nem resolvido (REQ06).

## O que mudou

Um resultado de phishing passa a mostrar pelo menos 3 razões sempre que há forma honesta de as dar, por esta ordem:

1. **Regras sobre o URL** (`explain()`), com três regras novas:
   - encurtadores de endereços (ex.: `t.co`, `is.gd`);
   - domínio falso no início do endereço (ex.: `ctt.pt.encomenda-pendente[.]com`);
   - marcas imitadas, com números no lugar de letras (`paypa1`), com letras que juntas parecem
     outra (`arnazon`: "rn" parece "m") ou com 1 a 2 letras diferentes (`netfiix`), usando a lista
     de marcas da TAR16.
2. **Passos do modelo** (`razoes_modelo()`): as características que mais aumentaram o risco no
   caminho da Árvore de Decisão, somando os passos de cada característica (numa árvore funda a mesma
   característica aparece em vários passos pequenos). Até 2, escritas em português e começadas por
   "Segundo o modelo". Só se mostram as que sobem o risco pelo menos 3 pontos e que se explicam ao
   utilizador: um comprimento a meio de um intervalo (ex.: 6 a 10 caracteres) não é mostrado.
3. **Último recurso**: a probabilidade estimada pelo modelo, se ainda faltarem razões. Se estiver a
   menos de 5 pontos do limiar, a frase avisa que é um caso duvidoso.

Não se acrescentam frases vazias: se mesmo assim houver menos de 3 razões, o caso fica com 2 e está
contado em baixo.

Os resultados legítimos não mudam: não recebem razões do modelo.

## Exemplos na CLI

Print: `EVD21_cli.png`.

```
> python -m src.app "hxxps://www.paypa1[.]com/signin"
Resultado:     PHISHING
Probabilidade: 78%
Sinais de risco:
  - Palavras típicas de phishing: signin.
  - Troca letras por números para imitar a marca paypal (paypa1).
  - Segundo o modelo, o nome do domínio tem 1 dígito, o que é mais comum nos domínios de phishing do treino.
  - Segundo o modelo, o nome do domínio tem pouca variedade de caracteres, o que é mais comum nos domínios de phishing do treino.

> python -m src.app "https://t.co/AbC123xyz"
Resultado:     PHISHING
Probabilidade: 100%
Sinais de risco:
  - É um encurtador de endereços: o destino real fica escondido e só se veria abrindo o URL.
  - Segundo o modelo, o nome do domínio é muito curto (1 carácter), o que é mais comum nos domínios de phishing do treino.
  - Segundo o modelo, o nome do domínio tem pouca variedade de caracteres, o que é mais comum nos domínios de phishing do treino.

> python -m src.app "hxxps://ctt.pt.encomenda-pendente[.]com/pagar"
Resultado:     PHISHING
Probabilidade: 56%
Sinais de risco:
  - Tem 2 subdomínios.
  - O domínio tem hífens (ex.: marca-segurança).
  - O início do endereço imita outro site (ctt.pt), mas o domínio verdadeiro é encomenda-pendente[.]com.
```

## Exemplo na interface web

Print: `EVD21_web.png` (app local, `http://localhost:8501`). Com `hxxps://www.paypa1[.]com/signin`,
a app mostra "Provável phishing", risco de 78%, e as mesmas 4 razões da CLI em "Sinais de risco".

## Antes e depois no conjunto externo da TAR11

Resultados que o modelo classifica como phishing em `data/externo/adversariais.txt` e
`data/externo/legitimos.txt`:

| Número de razões | v0.1 antes da TAR18 | v0.1 depois | v1.0 (TAR17) depois |
|---|---|---|---|
| 0 | 5 | 0 | 0 |
| 1 | 7 | 0 | 0 |
| 2 | 4 | 0 | 1 |
| 3 ou mais | 18 | 34 | 37 |
| Total de resultados de phishing | 34 | 34 | 38 |

A probabilidade (último recurso) foi usada em 5 casos com a v0.1 e em 8 com a v1.0.
As regras novas não apareceram em nenhum dos 61 URLs legítimos.

### Casos com menos de 3 razões e porquê

- **v1.0, `https://www.nytimes.com/section/technology`** (legítimo, falso positivo da v1.0): risco de 47%
  para um limiar de 46,5%. Não tem nenhum sinal nas regras. No caminho da árvore, só as vogais (29% das
  letras) sobem o risco de forma que se explique. O comprimento (7 caracteres) também sobe, mas só por
  estar entre 6 e 10, o que não é "curto" nem "longo". Fica com 2 razões: as vogais e o aviso de caso
  duvidoso. Antes desta revisão, `tinyurl.com` e `dropbox.com/login` estavam no mesmo caso e passaram a
  ter 3 razões (encurtador ou palavra "login", vogais e caso duvidoso).

### TST05 com um resultado "phishing" dado

O TST05 passou a chamar `razoes_phishing()` com um resultado "phishing" dado, sem depender da decisão
do modelo publicado (pedido da revisão e da issue #35). Com os 44 URLs de `adversariais.txt`, todos dados
como phishing:

| Número de razões | v0.1 | v1.0 |
|---|---|---|
| 2 | 3 | 2 |
| 3 ou mais | 41 | 42 |

Os casos com 2 razões são encurtadores (`bit.ly`, `cutt.ly` e, com a v0.1, `tinyurl.com`) num domínio que
o modelo considera normal: fica o aviso de encurtador e a probabilidade. Não há uma terceira razão honesta,
porque o destino está escondido e o URL não é aberto (REQ06).

## Verificação

- PR inicial: `python -m pytest`, 155 passed no PC do autor (143 + 12 da TAR18).
- Revisão: `tests/test_tar18.py` com 19 testes. O TST05 (`test_tst05_phishing_tem_pelo_menos_3_razoes`)
  dá um resultado "phishing" a 6 URLs, um por técnica, com um modelo sem árvore e a rede bloqueada
  (fixture `sem_rede`): só contam as regras e a probabilidade, por isso não depende do modelo.
  `test_tst05_razoes_com_qualquer_arvore` treina uma árvore de profundidade 12 no próprio teste.
  Resultados na revisão (David Miranda, 10/12/2026): 162 passed no ramo; 167 passed com o ramo da TAR17 (PR #40) junto ao main.

## Limitações

- As razões "Segundo o modelo" descrevem o que era mais comum no phishing do treino, não uma prova
  sobre o site. Num falso positivo, como `https://www.cp.pt/...`, explicam o erro do modelo
  (domínio muito curto, sem vogais) e não um risco real.
- Os passos do modelo funcionam com qualquer Árvore de Decisão. Com outro tipo de modelo,
  `razoes_modelo()` devolve uma lista vazia e ficam só as regras e a probabilidade.
- A lista de encurtadores e a lista de marcas não são exaustivas (ex.: `1inkedin` não é detetado
  como marca porque `linkedin` não está na lista de marcas).


