"""TAR05 (P3) - Interface web. Executar: streamlit run src/web.py

Usa as mesmas funções que a CLI (validate_url e predict). Não acede ao URL (REQ06).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # o Streamlit só adiciona src/ ao sys.path
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from src import lote  # noqa: E402
from src.predict import load_bundle, predict  # noqa: E402
from src.validation import validate_url  # noqa: E402

NOMES_MODELOS = {"arvore_decisao": "Árvore de Decisão", "regressao_logistica": "Regressão Logística"}

EXEMPLOS = [
    "https://pt.wikipedia.org/wiki/Phishing",
    "https://www.paypal.com@evil-example.tk/signin",
    "http://secure-login.cgd-verify-account.xyz/update",
]

st.set_page_config(page_title="PhishGuard", page_icon="🛡️")
st.title("PhishGuard")
st.caption("Deteção de URLs de phishing com Regressão Logística e Árvore de Decisão. "
           "Análise estática: o URL nunca é visitado.")

bundle = load_bundle()

with st.form("analise"):
    url = st.text_input("URL a analisar", placeholder="https://exemplo.com/login", max_chars=2048)
    enviado = st.form_submit_button("Analisar")

with st.expander("Exemplos para testar"):
    for e in EXEMPLOS:
        st.code(e, language=None)

if enviado:
    try:
        limpo = validate_url(url)
    except ValueError as e:
        st.error(str(e))
    else:
        r = predict(limpo)
        if r["label"] == "phishing":
            st.error(f"Provável phishing: probabilidade {r['prob']:.0%}")
        else:
            st.success(f"Provavelmente legítimo: probabilidade de phishing {r['prob']:.0%}")
        st.text(limpo)  # st.text mostra o texto sem interpretar Markdown nem HTML
        if r["label"] == "legitimo":
            risco, favor = st.columns(2)
        else:  # no phishing só mostramos os sinais de risco
            risco, favor = st.container(), None
        with risco:
            st.subheader("Sinais de risco")
            for razao in r["razoes"] or ["Nenhum."]:
                st.write("- " + razao)
        if favor is not None:
            with favor:
                st.subheader("Sinais a favor de legítimo")
                for razao in r["razoes_legitimo"] or ["Nenhum."]:
                    st.write("- " + razao)

# --- TAR12 (P5): análise em lote (REQ07) ---------------------------------------------------
@st.cache_data(show_spinner=False, max_entries=5)
def _analisar_lote(urls: tuple) -> list:
    """Guarda o resultado em cache: clicar numa linha não volta a analisar o ficheiro."""
    return lote.analisar_lote(list(urls))


st.subheader("Análise em lote")
st.caption(f"Ficheiro .txt ou .csv com um URL por linha (até 1 MB e {lote.MAX_URLS} URLs). "
           "Os URLs não são visitados.")
ficheiro = st.file_uploader("Ficheiro com URLs", type=["txt", "csv"])
if ficheiro is not None:
    try:
        if ficheiro.size > lote.MAX_BYTES:
            raise lote.LoteInvalido("O ficheiro excede 1 MB.")
        urls = lote.ler_urls(ficheiro.getvalue(), ficheiro.name)
    except lote.LoteInvalido as e:
        st.error(str(e))
    else:
        with st.spinner(f"A analisar {len(urls)} URLs..."):
            linhas = _analisar_lote(tuple(urls))
        r = lote.resumo(linhas)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("URLs", r["total"])
        c2.metric("Phishing", r["phishing"])
        c3.metric("Legítimos", r["legitimo"])
        c4.metric("Com erro", r["erros"])
        # st.dataframe mostra texto; não interpreta fórmulas, Markdown nem HTML.
        analisados = [x for x in linhas if not x["erro"]]
        com_erro = [x for x in linhas if x["erro"]]

        if analisados:
            # Os mais suspeitos primeiro; o CSV mantém a ordem do ficheiro.
            analisados.sort(key=lambda x: -float(x["prob"]))
            st.markdown("**Resultados**")
            tabela = pd.DataFrame({
                "URL": [x["url"] for x in analisados],
                "Resultado": ["🔴 Phishing" if x["label"] == "phishing"
                              else "🛡️ Confiança" if x.get("origem") == "lista_confianca"
                              else "🟢 Legítimo" for x in analisados],
                "Risco de phishing": [round(float(x["prob"]) * 100) for x in analisados],
                "Sinais": [len(x["razoes"].split("; ")) if x["razoes"] else 0 for x in analisados],
            })
            evento = st.dataframe(
                tabela,
                hide_index=True,
                height=min(36 * (len(tabela) + 1) + 8, 600),
                on_select="rerun",
                selection_mode="single-row",
                key="tabela_lote",
                column_config={
                    "URL": st.column_config.TextColumn(width=330),
                    "Resultado": st.column_config.TextColumn(width=120),
                    "Risco de phishing": st.column_config.ProgressColumn(
                        min_value=0, max_value=100, format="%d%%", width=125,
                        help="Probabilidade de ser phishing. Abaixo do limiar, o URL é classificado como legítimo."),
                    "Sinais": st.column_config.NumberColumn(
                        width=70, help="Número de sinais de risco. Clique na linha para os ver."),
                },
            )

            st.caption(f"Risco de phishing = probabilidade de o URL ser phishing. Abaixo de "
                       f"{bundle.get('threshold', 0.5):.0%} o URL é classificado como legítimo. "
                       "🛡️ = domínio oficial da lista de domínios de confiança.")

            selecionadas = evento.selection.rows
            if selecionadas:
                x = analisados[selecionadas[0]]
                with st.container(border=True):
                    st.text(x["url"])  # st.text não interpreta Markdown nem HTML
                    if x["label"] == "phishing":
                        st.error(f"Provável phishing: probabilidade {float(x['prob']):.0%}")
                    elif x.get("origem") == "lista_confianca":
                        st.success("Domínio oficial conhecido (lista de domínios de confiança): "
                                   f"risco de phishing {float(x['prob']):.0%}")
                    else:
                        st.success(f"Provavelmente legítimo: probabilidade de phishing {float(x['prob']):.0%}")
                    # As razões são frases fixas do predict.explain(), não texto do utilizador.
                    razoes = x["razoes"].split("; ") if x["razoes"] else ["Nenhum."]
                    st.markdown("**Sinais de risco**\n\n" + "\n".join("- " + r for r in razoes))
            else:
                st.caption("Clique numa linha (na caixa à esquerda) para ver os sinais de risco desse URL.")

        if com_erro:
            st.markdown(f"**URLs não analisados ({len(com_erro)})**")
            st.dataframe(
                pd.DataFrame({"URL": [x["url"] for x in com_erro], "Erro": [x["erro"] for x in com_erro]}),
                hide_index=True,
                height=min(36 * (len(com_erro) + 1) + 8, 400),
                column_config={
                    "URL": st.column_config.TextColumn(width=330),
                    "Erro": st.column_config.TextColumn(width="large"),
                },
            )

        st.download_button(
            "Descarregar resultados (CSV)",
            data=lote.csv_bytes(linhas),
            file_name="resultados.csv",
            mime="text/csv",
        )

res = bundle["resultados"]
with st.expander("Treino do modelo"):
    st.write(f"Modelo em uso: **{NOMES_MODELOS.get(bundle['model_name'], bundle['model_name'])}** "
             f"(limiar {bundle.get('threshold', 0.5):.2f}), dataset PhiUSIIL "
             f"({res['dataset']['dominios_unicos_usados']} domínios únicos, divisão 70/15/15, semente {res['semente']}).")
    tabela = pd.DataFrame(res["teste"]).T[["accuracy", "precision", "recall", "f1", "roc_auc"]]
    tabela.index = ["Referência (classe maioritária)", "Regressão Logística", "Árvore de Decisão"]
    st.dataframe(tabela)
    st.caption("Métricas no conjunto de teste. O modelo usa apenas o domínio registado. "
               "Os restantes sinais do URL são mostrados como explicação e não entram na decisão.")
