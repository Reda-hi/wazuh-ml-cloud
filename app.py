"""Comparaison des règles Wazuh seules et des règles + ML, sur le jeu de test.
Lancer depuis la racine du dépôt : streamlit run app.py
"""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
REF_RULES = {"100101", "100102", "100110", "100111"}


@st.cache_data
def load_data():
    preds = pd.read_csv(ROOT / "results" / "test_predictions.csv")
    threshold = json.loads((ROOT / "models" / "threshold.json").read_text())["threshold"]
    return preds, threshold


def read_alerts(text):
    """Accepte alerts.json (un objet par ligne), une liste JSON ou un export de l'indexer."""
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            obj = obj.get("hits", {}).get("hits", [obj])
    except json.JSONDecodeError:
        obj = [json.loads(line) for line in text.splitlines() if line.strip()]
    rows = []
    for a in obj:
        a = a.get("_source", a)
        rule, data = str(a.get("rule", {}).get("id", "")), a.get("data", {})
        if rule in REF_RULES and "account" in data and "event_time" in data:
            # fenêtre calculée avec event_time, jamais avec l'heure d'ingestion Wazuh
            start = pd.Timestamp(data["event_time"]).floor("5min")
            rows.append((rule, f"{data['account']}@{start:%Y-%m-%dT%H:%M}"))
    return pd.DataFrame(rows, columns=["rule", "window_id"])


def metrics(label, alert):
    tp = int((alert & (label == 1)).sum())
    fp = int((alert & (label == 0)).sum())
    fn = int((~alert & (label == 1)).sum())
    return {
        "Détectées (TP)": str(tp),
        "Manquées (FN)": str(fn),
        "Fausses alertes (FP)": str(fp),
        "Précision": f"{tp / (tp + fp):.3f}" if tp + fp else "-",
        "Rappel": f"{tp / (tp + fn):.3f}" if tp + fn else "-",
    }


st.set_page_config(page_title="Wazuh : règles seules ou avec ML", layout="wide")
st.title("Détection d'exfiltration : règles Wazuh et ML")

preds, official = load_data()
label = preds["label"]
st.caption(
    f"Jeu de test simulé : {len(preds)} fenêtres de 5 minutes, {int(label.sum())} suspectes. "
    "Une fenêtre compte une seule fois, même si elle reçoit plusieurs alertes."
)

upload = st.sidebar.file_uploader("Alertes Wazuh du test", type=["json"])
ref = None
if upload:
    alerts = read_alerts(upload.getvalue().decode("utf-8"))
    alerts = alerts[alerts["window_id"].isin(preds["window_id"])]
    if alerts.empty:
        st.sidebar.error("Aucune alerte de référence sur la période de test dans ce fichier.")
    else:
        ref = preds["window_id"].isin(alerts["window_id"])
        st.sidebar.write("Fenêtres alertées par règle :")
        st.sidebar.dataframe(alerts.drop_duplicates().groupby("rule").size().rename("fenêtres"))

tab_compare, tab_threshold, tab_examples = st.tabs(["Comparaison", "Seuil", "Exemples"])
ml = preds["score"] >= official

with tab_compare:
    st.subheader(f"Au seuil retenu ({official:.4f})")
    table = {"ML seul": metrics(label, ml)}
    if ref is None:
        st.info("Charge l'export des alertes Wazuh (barre latérale) pour afficher les règles.")
    else:
        table = {"Règles seules": metrics(label, ref), "Règles + ML": metrics(label, ref | ml), **table}
    st.table(pd.DataFrame(table))

with tab_threshold:
    thr = st.slider("Seuil du modèle", 0.01, 0.99, round(official, 2), 0.01)
    st.caption(f"Exploration seulement : le seuil officiel reste {official:.4f}, choisi sur la validation.")
    current = preds["score"] >= thr
    combined = current if ref is None else current | ref
    name = "ML seul" if ref is None else "Règles + ML"
    st.table(pd.DataFrame({name: {"Fenêtres en alerte": str(int(combined.sum())), **metrics(label, combined)}}))

    curve = []
    for i in range(1, 100):
        a = preds["score"] >= i / 100
        a = a if ref is None else a | ref
        curve.append({"Seuil": i / 100, "Fausses alertes": int((a & (label == 0)).sum()),
                      "Manquées": int((~a & (label == 1)).sum())})
    st.line_chart(pd.DataFrame(curve).set_index("Seuil"))

with tab_examples:
    view = preds.assign(ml=ml)
    choices = {
        "Détectées par le ML": ml & (label == 1),
        "Fausses alertes du ML": ml & (label == 0),
        "Manquées par le ML": ~ml & (label == 1),
    }
    if ref is not None:
        view = view.assign(regles=ref)
        choices = {
            "Vues par le ML, pas par les règles": ml & ~ref & (label == 1),
            "Vues par les règles, pas par le ML": ref & ~ml & (label == 1),
            "Fausses alertes des règles": ref & (label == 0),
            **choices,
        }
    choice = st.selectbox("Cas à examiner", list(choices))
    cols = ["window_id", "scenario", "label", "score", "ml"] + (["regles"] if ref is not None else [])
    selected = view.loc[choices[choice], cols].sort_values("score", ascending=False)
    st.write(f"{len(selected)} fenêtres")
    st.dataframe(selected, hide_index=True)
