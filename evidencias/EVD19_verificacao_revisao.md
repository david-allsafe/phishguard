# Verificação da revisão da TAR16

Executada em 10/12/2026, com Python 3.12.16.

## Testes

`python -m pytest -q` produziu **143 passed**. A execução adicional através de um audit hook do Python bloqueou criação de sockets, ligações e resolução DNS antes de importar o projeto. A importação de urllib3 tentou verificar o suporte IPv6 com um socket local, que foi bloqueado. Durante os testes registaram-se zero tentativas de rede.

Os testes TST11 verificam que qualquer nome de cliente em github.io, blogspot.com, pages.dev e vercel.app produz o mesmo vetor do domínio da plataforma. Verificam também a ausência dos seis sinais explicativos nas entradas do modelo, a ordem das 12 colunas, a compatibilidade das 11 colunas antigas e o agrupamento comum às duas versões.

## Auditoria das dependências

Comando executado com pip-audit 2.10.1:

```text
python -m pip_audit -r requirements.txt --strict --format json --output evidencias/EVD19_pip_audit.json
```

Resultado em 10/12/2026, código de saída 0. Foram analisados 53 pacotes e foram encontradas zero vulnerabilidades conhecidas. O resultado inclui idna 3.21, fonttools 4.69.1 e rapidfuzz 3.14.3. As dependências transitivas correspondem à resolução para Python 3.12 no ambiente Linux da execução. Deve repetir-se a auditoria no ambiente de publicação após instalar as dependências.

O relatório integral consta de EVD19_pip_audit.json. A consulta de vulnerabilidades usa os serviços de pacotes, independentemente da análise offline dos URLs (REQ06).

## Dados

O CSV com a assinatura documentada na EVD19 produziu 175 388 linhas, 131 996 legítimos e 43 392 phishing. O treino e a medição de desempenho pertencem à TAR17. A alteração remove a utilização direta dos novos sinais identificados na revisão. A avaliação externa continua necessária para medir generalização.
