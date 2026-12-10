# EVD21 - Razões nos resultados de phishing (TAR18, issue #35)

Autor: Ricardo Leite (P3). Data: 10/12/2026. Ramo: `TAR18-razoes-phishing`.
Requisito: REQ03 (TST05). Modelo usado: o da v0.1 (Árvore de Decisão), sem alterações.
Os URLs foram analisados só como texto: nenhum foi aberto nem resolvido (REQ06).

## O que mudou

Um resultado de phishing passa a mostrar sempre pelo menos 3 razões, por esta ordem:

1. **Regras sobre o URL** (`explain()`), com três regras novas:
   - encurtadores de endereços (ex.: `t.co`, `is.gd`);
   - domínio falso no início do endereço (ex.: `ctt.pt.encomenda-pendente[.]com`);
   - marcas imitadas, com números no lugar de letras (`paypa1`) ou com 1 a 2 letras
     diferentes (`rnicrosoft`), usando a lista de marcas da TAR16.
2. **Passos do modelo** (`razoes_modelo()`): até 2 passos da Árvore de Decisão que mais
   aumentaram o risco, escritos em português e começados por "Segundo o modelo".
3. **Último recurso**: a probabilidade estimada pelo modelo, se ainda faltarem razões.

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

Resultados de phishing em `data/externo/adversariais.txt` e `data/externo/legitimos.txt`
(34 resultados de phishing, com o mesmo modelo):

| Número de razões | Antes (main) | Depois (TAR18) |
|---|---|---|
| 0 | 5 | 0 |
| 1 | 7 | 0 |
| 2 | 4 | 0 |
| 3 ou mais | 18 | 34 |

Depois da alteração: 18 resultados com 3 razões, 10 com 4, 3 com 5 e 3 com 6. A probabilidade
(último recurso) foi usada em 4 casos: `1inkedin[.]com`, `cgd-pt[.]com`, `is.gd` e `cp.pt`.
As regras novas não apareceram em nenhum dos 61 URLs legítimos.

## Verificação

- `python -m pytest`: 155 passed no PC do autor (143 antes + 12 da TAR18 em `tests/test_tar18.py`).
- O TST05 cobre agora o phishing: `test_tst05_phishing_tem_pelo_menos_3_razoes` analisa todos os URLs
  do conjunto externo, com o acesso à rede bloqueado (fixture `sem_rede`).

## Limitações

- As razões "Segundo o modelo" descrevem o que era mais comum no phishing do treino, não uma prova
  sobre o site. Num falso positivo, como `https://www.cp.pt/...`, explicam o erro do modelo
  (domínio muito curto, sem vogais) e não um risco real.
- Os passos do modelo só existem com uma Árvore de Decisão. Se a TAR17 trocar o modelo,
  `razoes_modelo()` devolve uma lista vazia e fica só o último recurso: é preciso rever.
- A lista de encurtadores e a lista de marcas não são exaustivas (ex.: `1inkedin` não é detetado
  como marca porque `linkedin` não está na lista de marcas).
