# EVD14 - Análise dos falsos negativos por grupo (TAR13, REQ02)

Base: `EVD14_falsos_negativos.md` / `.csv` (amostra aleatória de 20 dos 3724 falsos negativos do
modelo v0.1 no conjunto de teste) e `EVD14_perfil_erros.json` (perfil de todos os erros).
Gerados por `src/experiencias_tar13.py`. Esta análise foi escrita à mão a partir desses ficheiros.

## Conclusão geral

Nenhum dos 20 domínios tem hífen, dígitos, TLD abusado ou palavra suspeita, que são os sinais que o
modelo usa para detetar phishing (ver EVD13). Em todos os falsos negativos do teste, o perfil é quase
igual ao dos domínios legítimos bem classificados:

| | Com hífen | Com dígitos | TLD abusado | Palavra suspeita |
|---|---|---|---|---|
| Falsos negativos (3724) | 2,8% | 0,3% | 0,1% | 0,0% |
| Verdadeiros negativos (legítimos, 17 866) | 2,6% | 0,1% | 0,0% | 0,1% |
| Verdadeiros positivos (phishing detetado, 2785) | 30,4% | 31,6% | 43,9% | 4,7% |

Com as 11 características atuais, estes domínios são indistinguíveis dos legítimos. Por isso, mudar
a profundidade ou o limiar não os recupera sem marcar também milhares de domínios legítimos (EVD12).

Dois nós folha da árvore concentram o problema: as folhas com probabilidade 0,382 e 0,437 têm
9473 e 6722 domínios do teste, dos quais só 16,7% e 20,3% são phishing, e contêm 2943 dos 3724
falsos negativos (79%).

## Grupo 1 - Domínio genérico só com letras (16 de 20: #5 a #20)

Domínios `.com`, `.net`, `.org`, `.ru` ou `.eu` com 8 a 21 letras, sem qualquer sinal suspeito. O
modelo dá-lhes 0,38 ou 0,44, abaixo do limiar de 0,51. Dentro do grupo há três padrões:

- **Nomes de negócio ou palavras compostas** (`empaquestransparentes`, `autorepuestosdml`,
  `goitsoluciones`, `yakuplucilingir`, `getenjoyment`, `worddustballprocess`): parecem sites de
  pequenas empresas ou domínios descartáveis. Se forem sites comprometidos, o domínio é legítimo e
  só o caminho ou o conteúdo da página revelariam o phishing, que o modelo não vê.
- **Possível imitação de marca** (`appnexusmutual`, `freedomapesclub`, `taobtianmb`): combinam ou
  deformam nomes de marcas e projetos conhecidos. O modelo não tem nenhuma característica que compare
  o domínio com uma lista de marcas.
- **Sequências curtas e pouco pronunciáveis** (`huixunzhi`, `ninoxins`, `balancview`, `dbimages`,
  `metaloteka`): a entropia e a proporção de vogais não chegam para os separar, porque muitos
  domínios legítimos curtos têm valores parecidos (estas duas características têm importância baixa
  no EVD13).

## Grupo 2 - Sufixo composto de país (4 de 20: #1 a #4)

`.co.uk`, `.co.tz`, `.co.ke` e `.com.ng`, com as probabilidades mais baixas da amostra (0,12 a 0,35).
No dataset, só 12,6% dos domínios com sufixo de dois níveis são phishing, contra 26,2% dos de um
nível. O modelo aprendeu que "sufixo composto = legítimo" (`tld_num_labels` e `tld_length` estão no
top 3 por permutação). Nomes como `salamanderfire` ou `letstalkaboutit` parecem negócios reais, o que
sugere sites comprometidos, um caso que a análise só do domínio não consegue resolver (limitação já
registada no README e consequência do REQ06).

## O que poderia ajudar na v1.0 (sem aceder à rede)

1. Semelhança com marcas conhecidas (distância de edição a uma lista de marcas) - Grupo 1, imitação.
2. Proporção de palavras de dicionário e n-gramas de caracteres - Grupo 1, sequências curtas.
3. TLD como categoria aprendida nos dados, em vez da lista fixa `ABUSED_TLDS`.
4. Mais dados de phishing "limpo" e legítimos que não sejam só páginas iniciais `https://www.`,
   para não repetir a fuga de informação descrita no README.

Nenhuma destas melhorias garante recall de 90% com precisão útil. Os sites comprometidos (Grupo 2 e
parte do Grupo 1) exigem informação que o PhishGuard não usa por desenho.
