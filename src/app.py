"""TAR05 (P3) — Interface CLI. Executar: python -m src.app "<url>"

TAR12 (P5) — Análise em lote: python -m src.app --lote urls.txt --saida resultados.csv
"""

import argparse
import sys
import time
from pathlib import Path

from src import lote
from src.predict import predict
from src.validation import validate_url


def mostrar_grupo(titulo: str, sinais: list) -> None:
    print(f"{titulo}:")
    if sinais:
        for sinal in sinais:
            print(f"  - {sinal}")
    else:
        print("  (nenhum)")


def analisar(url_bruto: str) -> int:
    try:
        url = validate_url(url_bruto)
    except ValueError as e:
        print(f"Erro: {e}")
        return 1

    inicio = time.perf_counter()
    try:
        r = predict(url)
    except Exception:
        print("Erro: não foi possível analisar o URL.")
        return 2
    duracao = time.perf_counter() - inicio

    print(f"URL:           {url}")
    print(f"Resultado:     {r['label'].upper()}")
    print(f"Probabilidade: {r['prob']:.0%}")
    print(f"Tempo:         {duracao:.3f} s")
    mostrar_grupo("Sinais de risco", r["razoes"])
    if r["label"] == "legitimo":
        mostrar_grupo("Sinais a favor de legítimo", r["razoes_legitimo"])
    return 0


def analisar_ficheiro(entrada: Path, saida: Path) -> int:
    """TAR12 - Análise em lote: lê um .txt/.csv e escreve um CSV com os resultados."""
    if entrada.resolve() == saida.resolve():
        print("Erro: o ficheiro de saída não pode ser o mesmo que o de entrada.")
        return 1
    try:
        with open(entrada, "rb") as f:
            conteudo = f.read(lote.MAX_BYTES + 1)  # não lê mais do que o limite
        urls = lote.ler_urls(conteudo, entrada.name)
    except FileNotFoundError:
        print(f"Erro: o ficheiro {entrada} não existe.")
        return 1
    except OSError:
        print(f"Erro: não foi possível ler o ficheiro {entrada}.")
        return 1
    except lote.LoteInvalido as e:
        print(f"Erro: {e}")
        return 1

    inicio = time.perf_counter()
    linhas = lote.analisar_lote(urls)
    duracao = time.perf_counter() - inicio
    try:
        saida.write_bytes(lote.csv_bytes(linhas))
    except OSError:
        print(f"Erro: não foi possível escrever o ficheiro {saida}.")
        return 1

    r = lote.resumo(linhas)
    print(f"URLs analisados: {r['total']}")
    print(f"Phishing:        {r['phishing']}")
    print(f"Legítimos:       {r['legitimo']}")
    print(f"Com erro:        {r['erros']}")
    print(f"Tempo:           {duracao:.2f} s")
    print(f"Resultados em:   {saida}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.app",
        description="PhishGuard: deteta URLs de phishing por análise estática (não acede ao URL).",
    )
    parser.add_argument("url", nargs="?", help='URL a analisar, entre aspas (ex.: "https://exemplo.pt")')
    parser.add_argument("--lote", type=Path, metavar="FICHEIRO",
                        help="ficheiro .txt ou .csv com um URL por linha (até 1 MB e 1000 URLs)")
    parser.add_argument("--saida", type=Path, metavar="CSV",
                        help="ficheiro CSV onde guardar os resultados do lote")
    args = parser.parse_args(argv)

    if args.lote:
        if args.url:
            parser.error("indique um URL ou --lote, não os dois.")
        if not args.saida:
            parser.error("--lote precisa de --saida (ex.: --saida resultados.csv).")
        return analisar_ficheiro(args.lote, args.saida)
    if args.saida:
        parser.error("--saida só se usa com --lote.")
    if not args.url:
        parser.error('indique um URL (ex.: python -m src.app "https://exemplo.pt") ou --lote.')
    return analisar(args.url)


if __name__ == "__main__":
    sys.exit(main())