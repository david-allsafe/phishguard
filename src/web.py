"""TAR05 (P3) - Interface web. Executar: streamlit run src/web.py

Usa as mesmas funções que a CLI (validate_url e predict). Não acede ao URL (REQ06).
TAR12 (P5): análise em lote (REQ07) e revisão do design da interface.

Segurança da interface: o HTML próprio (estilos, cabeçalho, cartões) só contém texto
fixo e números formatados por nós. Tudo o que vem do utilizador (URLs, ficheiros)
é mostrado com st.code, st.text ou st.dataframe, que não interpretam HTML nem Markdown.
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

# Texto e classe CSS de cada tipo de resultado.
VEREDITOS = {
    "phishing": ("Provável phishing", "phishing"),
    "legitimo": ("Provavelmente legítimo", "legitimo"),
    "lista_confianca": ("Domínio oficial de confiança", "confianca"),
}

CSS = """
<style>
#MainMenu, footer, [data-testid="stDecoration"], [data-testid="InputInstructions"] {display: none;}
.block-container {max-width: 1080px; padding-top: 2.5rem; padding-bottom: 4rem;}
h1, h2, h3 {letter-spacing: -0.01em;}

.pg-header {display: flex; align-items: center; gap: 14px; margin-bottom: .35rem;}
.pg-logo {width: 42px; height: 42px; border-radius: 10px; display: flex; align-items: center;
          justify-content: center; background: linear-gradient(135deg, #2563EB, #1E3A8A);}
.pg-brand {font-size: 1.75rem; font-weight: 700; line-height: 1.1; color: #F8FAFC;}
.pg-tagline {color: #94A3B8; font-size: .95rem; margin: .2rem 0 .9rem 0;}
.pg-badges {display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 1.6rem;}
.pg-badge {border: 1px solid #1F2A44; background: #111A2C; color: #CBD5E1; border-radius: 999px;
           padding: 3px 12px; font-size: .78rem;}

.pg-result {border-radius: 12px; padding: 20px 22px; border: 1px solid; margin: .4rem 0 1rem 0;}
.pg-result.phishing  {background: rgba(239, 68, 68, .07);  border-color: rgba(239, 68, 68, .45);}
.pg-result.legitimo  {background: rgba(34, 197, 94, .07);  border-color: rgba(34, 197, 94, .45);}
.pg-result.confianca {background: rgba(59, 130, 246, .08); border-color: rgba(59, 130, 246, .5);}
.pg-kicker {font-size: .72rem; text-transform: uppercase; letter-spacing: .09em; color: #94A3B8;}
.pg-verdict {font-size: 1.45rem; font-weight: 650; margin: .15rem 0 .9rem 0;}
.phishing  .pg-verdict {color: #F87171;}
.legitimo  .pg-verdict {color: #4ADE80;}
.confianca .pg-verdict {color: #60A5FA;}
.pg-stats {display: flex; gap: 36px; flex-wrap: wrap;}
.pg-stat-value {font-size: 1.15rem; font-weight: 600; color: #F1F5F9;}
.pg-bar {height: 6px; border-radius: 3px; background: #1E293B; margin-top: 14px; overflow: hidden;}
.pg-bar > div {height: 100%; border-radius: 3px;}
.phishing  .pg-bar > div {background: #EF4444;}
.legitimo  .pg-bar > div {background: #22C55E;}
.confianca .pg-bar > div {background: #3B82F6;}

.pg-section {font-size: .8rem; text-transform: uppercase; letter-spacing: .08em; color: #94A3B8;
             margin: 1.2rem 0 .4rem 0; font-weight: 600;}
.pg-footer {color: #64748B; font-size: .78rem; margin-top: 3rem; border-top: 1px solid #1E293B;
            padding-top: 1rem;}
</style>
"""

LOGO_SVG = """<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#F8FAFC"
stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 4.5-3.4
8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/></svg>"""


def cartao_resultado(tipo: str, prob: float, limiar: float, extra: str = "") -> None:
    """Cartão com o veredito. Só recebe valores calculados por nós (nunca texto do utilizador)."""
    texto, classe = VEREDITOS[tipo]
    largura = max(2, round(prob * 100))
    st.markdown(
        f"""<div class="pg-result {classe}">
  <div class="pg-kicker">Resultado</div>
  <div class="pg-verdict">{texto}</div>
  <div class="pg-stats">
    <div><div class="pg-kicker">Risco de phishing</div><div class="pg-stat-value">{prob:.0%}</div></div>
    <div><div class="pg-kicker">Limiar de decisão</div><div class="pg-stat-value">{limiar:.0%}</div></div>
    {extra}
  </div>
  <div class="pg-bar"><div style="width:{largura}%"></div></div>
</div>""",
        unsafe_allow_html=True,
    )


def lista_sinais(titulo: str, sinais: list) -> None:
    """As razões são frases fixas do predict.explain(), não texto do utilizador."""
    st.markdown(f'<div class="pg-section">{titulo}</div>', unsafe_allow_html=True)
    if sinais:
        st.markdown("\n".join(f"- {s}" for s in sinais))
    else:
        st.caption("Nenhum.")


@st.cache_data(show_spinner=False, max_entries=5)
def _analisar_lote(urls: tuple) -> list:
    """Guarda o resultado em cache: clicar numa linha não volta a analisar o ficheiro."""
    return lote.analisar_lote(list(urls))


def _cor_resultado(valor: str) -> str:
    return {
        "Phishing": "color: #F87171; font-weight: 600",
        "Legítimo": "color: #4ADE80; font-weight: 600",
        "Confiança": "color: #60A5FA; font-weight: 600",
    }.get(valor, "")


# --- Página -------------------------------------------------------------------------------

st.set_page_config(page_title="PhishGuard - Deteção de phishing", page_icon=":material/shield:",
                   layout="centered")
st.markdown(CSS, unsafe_allow_html=True)

bundle = load_bundle()
limiar = float(bundle.get("threshold", 0.5))
nome_modelo = NOMES_MODELOS.get(bundle["model_name"], bundle["model_name"])

st.markdown(
    f"""<div class="pg-header"><div class="pg-logo">{LOGO_SVG}</div>
<div class="pg-brand">PhishGuard</div></div>
<div class="pg-tagline">Deteção de URLs de phishing por análise estática, com aprendizagem automática.</div>
<div class="pg-badges">
  <span class="pg-badge">O URL nunca é visitado</span>
  <span class="pg-badge">Sem acesso à rede</span>
  <span class="pg-badge">Modelo: {nome_modelo}</span>
  <span class="pg-badge">Modelo verificado por SHA-256</span>
</div>""",
    unsafe_allow_html=True,
)

aba_url, aba_lote, aba_modelo = st.tabs(["Analisar URL", "Análise em lote", "Sobre o modelo"])

# --- Um URL -------------------------------------------------------------------------------
with aba_url:
    with st.form("analise", border=False):
        col_input, col_botao = st.columns([5, 1], vertical_alignment="bottom")
        url = col_input.text_input("Endereço (URL)", placeholder="https://exemplo.com/login",
                                   max_chars=2048)
        enviado = col_botao.form_submit_button("Analisar", type="primary", use_container_width=True)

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
            tipo = "phishing" if r["label"] == "phishing" else r.get("origem", "modelo")
            tipo = tipo if tipo in VEREDITOS else "legitimo"
            cartao_resultado(tipo, r["prob"], limiar)
            st.code(limpo, language=None, wrap_lines=True)  # não interpreta HTML nem Markdown

            if r["label"] == "legitimo":
                risco, favor = st.columns(2, gap="large")
            else:  # no phishing só mostramos os sinais de risco
                risco, favor = st.container(), None
            with risco:
                lista_sinais("Sinais de risco", r["razoes"])
            if favor is not None:
                with favor:
                    lista_sinais("Sinais a favor de legítimo", r["razoes_legitimo"])

# --- Lote (TAR12, REQ07) ------------------------------------------------------------------
with aba_lote:
    st.caption(f"Ficheiro .txt ou .csv com um URL por linha, até 1 MB e {lote.MAX_URLS} URLs. "
               "Os URLs não são visitados. Os inválidos são assinalados e a análise continua.")
    ficheiro = st.file_uploader("Ficheiro com URLs", type=["txt", "csv"], label_visibility="collapsed")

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
            resumo = lote.resumo(linhas)

            c1, c2, c3, c4 = st.columns(4)
            for coluna, titulo, valor in (
                (c1, "URLs", resumo["total"]),
                (c2, "Phishing", resumo["phishing"]),
                (c3, "Legítimos", resumo["legitimo"]),
                (c4, "Não analisados", resumo["erros"]),
            ):
                with coluna.container(border=True):
                    st.metric(titulo, valor)

            analisados = [x for x in linhas if not x["erro"]]
            com_erro = [x for x in linhas if x["erro"]]

            if analisados:
                analisados.sort(key=lambda x: -float(x["prob"]))  # o CSV mantém a ordem do ficheiro
                st.markdown('<div class="pg-section">Resultados</div>', unsafe_allow_html=True)
                tabela = pd.DataFrame({
                    "URL": [x["url"] for x in analisados],
                    "Resultado": ["Phishing" if x["label"] == "phishing"
                                  else "Confiança" if x.get("origem") == "lista_confianca"
                                  else "Legítimo" for x in analisados],
                    "Risco": [round(float(x["prob"]) * 100) for x in analisados],
                    "Sinais": [len(x["razoes"].split("; ")) if x["razoes"] else 0 for x in analisados],
                })
                # st.dataframe mostra texto: não interpreta fórmulas, Markdown nem HTML.
                evento = st.dataframe(
                    tabela.style.map(_cor_resultado, subset=["Resultado"]),
                    hide_index=True,
                    height=min(36 * (len(tabela) + 1) + 8, 600),
                    on_select="rerun",
                    selection_mode="single-row",
                    key="tabela_lote",
                    column_config={
                        "URL": st.column_config.TextColumn(width=360),
                        "Resultado": st.column_config.TextColumn(width=110),
                        "Risco": st.column_config.ProgressColumn(
                            "Risco de phishing", min_value=0, max_value=100, format="%d%%", width=150,
                            help="Probabilidade de ser phishing."),
                        "Sinais": st.column_config.NumberColumn(
                            width=80, help="Número de sinais de risco."),
                    },
                )
                st.caption(f"Abaixo de {limiar:.0%} de risco, o URL é classificado como legítimo. "
                           "Confiança: domínio oficial da lista de domínios de confiança. "
                           "Selecione uma linha para ver o detalhe.")

                selecionadas = evento.selection.rows
                if selecionadas:
                    x = analisados[selecionadas[0]]
                    tipo = "phishing" if x["label"] == "phishing" else x.get("origem", "modelo")
                    tipo = tipo if tipo in VEREDITOS else "legitimo"
                    with st.container(border=True):
                        cartao_resultado(tipo, float(x["prob"]), limiar)
                        st.code(x["url"], language=None, wrap_lines=True)
                        lista_sinais("Sinais de risco", x["razoes"].split("; ") if x["razoes"] else [])

            if com_erro:
                st.markdown(f'<div class="pg-section">Não analisados ({len(com_erro)})</div>',
                            unsafe_allow_html=True)
                st.dataframe(
                    pd.DataFrame({"URL": [x["url"] for x in com_erro],
                                  "Motivo": [x["erro"] for x in com_erro]}),
                    hide_index=True,
                    height=min(36 * (len(com_erro) + 1) + 8, 400),
                    column_config={
                        "URL": st.column_config.TextColumn(width=360),
                        "Motivo": st.column_config.TextColumn(width="large"),
                    },
                )

            st.download_button(
                "Descarregar resultados (CSV)",
                data=lote.csv_bytes(linhas),
                file_name="resultados.csv",
                mime="text/csv",
                type="primary",
                icon=":material/download:",
            )

# --- Sobre o modelo -----------------------------------------------------------------------
with aba_modelo:
    res = bundle["resultados"]
    c1, c2, c3 = st.columns(3)
    with c1.container(border=True):
        st.metric("Modelo em uso", nome_modelo)
    with c2.container(border=True):
        st.metric("Limiar de decisão", f"{limiar:.0%}")
    with c3.container(border=True):
        st.metric("Domínios de treino", f"{res['dataset']['dominios_unicos_usados']:,}".replace(",", " "))

    st.markdown('<div class="pg-section">Métricas no conjunto de teste (PhiUSIIL)</div>',
                unsafe_allow_html=True)
    metricas = pd.DataFrame(res["teste"]).T[["accuracy", "precision", "recall", "f1", "roc_auc"]]
    metricas.index = ["Referência (classe maioritária)", "Regressão Logística", "Árvore de Decisão"]
    metricas.columns = ["Exatidão", "Precisão", "Recall", "F1", "ROC AUC"]
    st.dataframe(
        metricas,
        column_config={
            "_index": st.column_config.TextColumn("Modelo", width=240),
            **{c: st.column_config.NumberColumn(format="%.3f") for c in metricas.columns},
        },
    )
    st.caption(f"Dataset PhiUSIIL, divisão 70/15/15, semente {res['semente']}. O modelo usa apenas o "
               "domínio registado; os restantes sinais do URL servem para explicar o resultado e não "
               "entram na decisão. Os domínios da lista de confiança não passam pelo modelo.")

st.markdown('<div class="pg-footer">PhishGuard - projeto académico. '
            "Os resultados são uma estimativa e não substituem a verificação humana.</div>",
            unsafe_allow_html=True)
