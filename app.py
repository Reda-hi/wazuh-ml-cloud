"""Comparaison des règles Wazuh seules et des règles + ML, sur le jeu de test.
Lancer depuis la racine du dépôt : streamlit run app.py
"""
import json
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from common import window_id  # découpage en fenêtres commun à toute l'équipe

REF_RULES = {
    "100101": "Accès hors horaires",
    "100102": "Adresse inconnue",
    "100110": "Téléchargement massif",
    "100111": "Énumération",
}
ML_RULE = "100201"
SCENARIOS = {
    "normal": "Activité normale",
    "mass_download": "Téléchargement massif",
    "bucket_enumeration": "Énumération de buckets",
    "off_hours_access": "Accès hors horaires",
    "compromised_account": "Compte compromis",
}
CONFIGS = ["Règles seules", "Règles + ML", "ML seul"]


@st.cache_data
def load_predictions():
    preds = pd.read_csv(ROOT / "results" / "test_predictions.csv")
    config = json.loads((ROOT / "models" / "threshold.json").read_text(encoding="utf-8"))
    return preds, config["threshold"]


@st.cache_data
def read_alerts(text):
    """Accepte un export de l'indexer, une liste JSON ou alerts.json (un objet par ligne).

    Renvoie une ligne par couple (règle, fenêtre).
    """
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            obj = obj["hits"]["hits"] if "hits" in obj else [obj]
    except json.JSONDecodeError:
        obj = [json.loads(line) for line in text.splitlines() if line.strip()]

    rows = []
    for alert in obj:
        alert = alert.get("_source", alert)
        rule = str(alert.get("rule", {}).get("id", ""))
        data = alert.get("data", {})
        if rule in REF_RULES and "account" in data and "event_time" in data:
            # fenêtre calculée avec event_time, jamais avec l'heure d'ingestion Wazuh
            rows.append((rule, window_id(data["account"], data["event_time"])))
        elif rule == ML_RULE and "window_id" in data:
            rows.append((rule, data["window_id"]))
    return pd.DataFrame(rows, columns=["rule", "window_id"]).drop_duplicates()


@st.cache_data
def load_events():
    """Journaux d'origine du jeu de test, rangés par fenêtre."""
    path = ROOT / "data" / "events.jsonl"
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as f:
        events = [json.loads(line) for line in f if line.strip()]
    events = pd.DataFrame(events)
    events = events[events["event_time"] >= "2026-12-01"].copy()
    events["window_id"] = [window_id(a, t) for a, t in zip(events["account"], events["event_time"])]
    return events


def volume(size):
    for unit, factor in [("Go", 1e9), ("Mo", 1e6)]:
        if size >= factor:
            return f"{size / factor:.1f} {unit}"
    return f"{size / 1e3:.1f} Ko"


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

preds, official = load_predictions()
label = preds["label"]
st.caption(
    f"Jeu de test simulé : {len(preds)} fenêtres de 5 minutes, {int(label.sum())} suspectes. "
    "Une fenêtre compte une seule fois, même si elle reçoit plusieurs alertes."
)

# --- Alertes Wazuh : export du dépôt par défaut, ou fichier chargé à la main ---
upload = st.sidebar.file_uploader("Autre export d'alertes Wazuh (facultatif)", type=["json"])
default = ROOT / "results" / "alertes_test.json"
if upload is None and not default.exists():
    st.error("results/alertes_test.json est introuvable : charge un export dans la barre latérale.")
    st.stop()
try:
    text = upload.getvalue().decode("utf-8-sig") if upload else default.read_text(encoding="utf-8-sig")
    alerts = read_alerts(text)
except (ValueError, KeyError, AttributeError) as error:
    st.error(f"Fichier d'alertes illisible : {error}")
    st.stop()

alerts = alerts[alerts["window_id"].isin(preds["window_id"])]
ref_alerts = alerts[alerts["rule"] != ML_RULE]
if ref_alerts.empty:
    st.error("Aucune alerte de référence sur la période de test dans ce fichier.")
    st.stop()

ref = preds["window_id"].isin(ref_alerts["window_id"])
ml_csv = preds["score"] >= official
ml = preds["window_id"].isin(alerts.loc[alerts["rule"] == ML_RULE, "window_id"])

st.sidebar.write(f"Source : {upload.name if upload else 'results/alertes_test.json'}")
st.sidebar.write("Fenêtres alertées par règle :")
per_rule = alerts.groupby("rule").size()
st.sidebar.markdown("\n".join(
    f"- **{rule}** {REF_RULES.get(rule, 'Prédiction ML')} : {n}" for rule, n in per_rule.items()
))

# Les alertes 100201 doivent correspondre aux décisions du modèle au seuil retenu
gap = int((ml != ml_csv).sum())
if gap:
    st.warning(
        f"Les alertes ML (100201) de cet export diffèrent du modèle sur {gap} fenêtres : "
        "export incomplet ou prédictions non réinjectées."
    )
else:
    st.sidebar.success(f"Alertes ML Wazuh conformes au modèle ({int(ml.sum())} fenêtres).")

view = preds.assign(regles=ref, ml=ml)
tab_compare, tab_threshold, tab_examples = st.tabs(["Comparaison", "Seuil", "Exemples"])

with tab_compare:
    st.subheader(f"Au seuil retenu ({official:.4f})")
    st.table(pd.DataFrame({
        "Règles seules": metrics(label, ref),
        "Règles + ML": metrics(label, ref | ml),
        "ML seul": metrics(label, ml),
    }))

    st.subheader("Rappel par scénario d'attaque")
    attacks = view[view["label"] == 1].assign(both=lambda d: d["regles"] | d["ml"])
    attacks["scenario"] = attacks["scenario"].replace(SCENARIOS)
    flags = attacks.groupby("scenario")[["regles", "both", "ml"]]
    recall = flags.mean().mul(100).round(1).set_axis(CONFIGS, axis=1)
    long = recall.reset_index().melt("scenario", var_name="Détection", value_name="Rappel (%)")
    st.altair_chart(
        alt.Chart(long).mark_bar().encode(
            x=alt.X("scenario:N", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=False, labelExpr="split(datum.label, ' ')")),
            xOffset=alt.XOffset("Détection:N", sort=CONFIGS),
            y=alt.Y("Rappel (%):Q", scale=alt.Scale(domain=[0, 100])),
            color=alt.Color("Détection:N", sort=CONFIGS, legend=alt.Legend(orient="top", title=None)),
            tooltip=["scenario", "Détection", "Rappel (%)"],
        ),
        width="stretch",
    )
    counts = flags.sum().set_axis(CONFIGS, axis=1)
    counts["Fenêtres suspectes"] = attacks.groupby("scenario").size()
    st.caption("Nombre de fenêtres détectées par scénario")
    st.dataframe(counts.rename_axis("Scénario"))

with tab_threshold:
    thr = st.slider("Seuil du modèle", 0.0, 1.0, float(official), 0.0005, format="%.4f")
    st.caption(f"Exploration seulement : le seuil officiel reste {official:.4f}, choisi sur la validation.")
    current = preds["score"] >= thr
    st.table(pd.DataFrame({
        name: {"Fenêtres en alerte": str(int(a.sum())), **metrics(label, a)}
        for name, a in [("Règles + ML", ref | current), ("ML seul", current)]
    }))

    curve = []
    for i in range(1, 100):
        a = ref | (preds["score"] >= i / 100)
        curve.append({"Seuil": i / 100, "Fausses alertes": int((a & (label == 0)).sum()),
                      "Manquées": int((~a & (label == 1)).sum())})
    st.write("Effet du seuil sur Règles + ML")
    st.line_chart(pd.DataFrame(curve).set_index("Seuil"))

with tab_examples:
    choices = {
        "Vues par le ML, pas par les règles": ml & ~ref & (label == 1),
        "Vues par les règles, pas par le ML": ref & ~ml & (label == 1),
        "Manquées par les deux": ~ref & ~ml & (label == 1),
        "Fausses alertes du ML": ml & (label == 0),
        "Fausses alertes des règles": ref & (label == 0),
        "Détectées par les deux": ref & ml & (label == 1),
    }
    choice = st.selectbox("Cas à examiner", list(choices))
    cols = ["window_id", "scenario", "label", "score", "ml", "regles"]
    selected = view.loc[choices[choice], cols].sort_values("score", ascending=False)
    st.write(f"{len(selected)} fenêtres")
    st.dataframe(
        selected.assign(
            scenario=selected["scenario"].replace(SCENARIOS),
            label=selected["label"].map({1: "Suspecte", 0: "Normale"}),
        ),
        hide_index=True,
        column_config={
            "window_id": "Fenêtre", "scenario": "Scénario", "label": "Réalité",
            "score": st.column_config.NumberColumn("Score ML", format="%.3f"),
            "ml": "Alerte ML", "regles": "Alerte règles",
        },
    )

    if not selected.empty:
        chosen = st.selectbox("Fenêtre à détailler", selected["window_id"])
        row = selected[selected["window_id"] == chosen].iloc[0]
        fired = sorted(alerts.loc[(alerts["window_id"] == chosen) & (alerts["rule"] != ML_RULE), "rule"])
        c1, c2, c3 = st.columns(3)
        c1.metric("Réalité", "Suspecte" if row["label"] == 1 else "Normale")
        c2.metric("Score ML", f"{row['score']:.3f}", "alerte" if row["ml"] else "pas d'alerte",
                  delta_color="off", delta_arrow="off")
        c3.metric("Règles déclenchées", ", ".join(fired) or "aucune")

        events = load_events()
        if events is None:
            st.info("data/events.jsonl est introuvable : journaux d'origine non affichés.")
        else:
            logs = events[events["window_id"] == chosen]
            st.write(
                f"Journaux d'origine : {len(logs)} événements, "
                f"{volume(logs['bytes'].sum())}, {int((logs['status_code'] == 403).sum())} refus (403)"
            )
            st.dataframe(
                logs[["event_time", "action", "bucket", "object_key", "bytes", "status_code", "src_ip"]],
                hide_index=True,
            )
