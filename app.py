"""Comparison of Wazuh rules alone and rules + ML, on the test set.
Run from the repository root: streamlit run app.py
"""
import json
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from common import window_id  # windowing shared by the whole team

REF_RULES = {
    "100101": "Off-hours access",
    "100102": "Unknown address",
    "100110": "Mass download",
    "100111": "Enumeration",
}
ML_RULE = "100201"
SCENARIOS = {
    "normal": "Normal activity",
    "mass_download": "Mass download",
    "bucket_enumeration": "Bucket enumeration",
    "off_hours_access": "Off-hours access",
    "compromised_account": "Compromised account",
}
CONFIGS = ["Rules only", "Rules + ML", "ML only"]


@st.cache_data
def load_predictions():
    preds = pd.read_csv(ROOT / "results" / "test_predictions.csv")
    config = json.loads((ROOT / "models" / "threshold.json").read_text(encoding="utf-8"))
    return preds, config["threshold"]


@st.cache_data
def read_alerts(text):
    """Accepts an indexer export, a JSON list or alerts.json (one object per line).

    Returns one row per (rule, window) pair.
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
            # window computed from event_time, never from the Wazuh ingestion time
            rows.append((rule, window_id(data["account"], data["event_time"])))
        elif rule == ML_RULE and "window_id" in data:
            rows.append((rule, data["window_id"]))
    return pd.DataFrame(rows, columns=["rule", "window_id"]).drop_duplicates()


@st.cache_data
def load_events():
    """Original test-set logs, grouped by window."""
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
    for unit, factor in [("GB", 1e9), ("MB", 1e6)]:
        if size >= factor:
            return f"{size / factor:.1f} {unit}"
    return f"{size / 1e3:.1f} KB"


def metrics(label, alert):
    tp = int((alert & (label == 1)).sum())
    fp = int((alert & (label == 0)).sum())
    fn = int((~alert & (label == 1)).sum())
    return {
        "Detected (TP)": str(tp),
        "Missed (FN)": str(fn),
        "False alerts (FP)": str(fp),
        "Precision": f"{tp / (tp + fp):.3f}" if tp + fp else "-",
        "Recall": f"{tp / (tp + fn):.3f}" if tp + fn else "-",
    }


st.set_page_config(page_title="Wazuh: rules alone or with ML", layout="wide")
st.title("Exfiltration detection: Wazuh rules and ML")

preds, official = load_predictions()
label = preds["label"]
st.caption(
    f"Simulated test set: {len(preds)} five-minute windows, {int(label.sum())} suspicious. "
    "A window counts once, even if it receives several alerts."
)

# --- Wazuh alerts: repository export by default, or an uploaded file ---
upload = st.sidebar.file_uploader("Another Wazuh alert export (optional)", type=["json"])
default = ROOT / "results" / "alertes_test.json"
if upload is None and not default.exists():
    st.error("results/alertes_test.json not found: upload an export in the sidebar.")
    st.stop()
try:
    text = upload.getvalue().decode("utf-8-sig") if upload else default.read_text(encoding="utf-8-sig")
    alerts = read_alerts(text)
except (ValueError, KeyError, AttributeError) as error:
    st.error(f"Unreadable alert file: {error}")
    st.stop()

alerts = alerts[alerts["window_id"].isin(preds["window_id"])]
ref_alerts = alerts[alerts["rule"] != ML_RULE]
if ref_alerts.empty:
    st.error("No reference alert for the test period in this file.")
    st.stop()

ref = preds["window_id"].isin(ref_alerts["window_id"])
ml_csv = preds["score"] >= official
ml = preds["window_id"].isin(alerts.loc[alerts["rule"] == ML_RULE, "window_id"])

st.sidebar.write(f"Source: {upload.name if upload else 'results/alertes_test.json'}")
st.sidebar.write("Alerted windows per rule:")
per_rule = alerts.groupby("rule").size()
st.sidebar.markdown("\n".join(
    f"- **{rule}** {REF_RULES.get(rule, 'ML prediction')}: {n}" for rule, n in per_rule.items()
))

# Rule 100201 alerts must match the model decisions at the chosen threshold
gap = int((ml != ml_csv).sum())
if gap:
    st.warning(
        f"The ML alerts (100201) in this export differ from the model on {gap} windows: "
        "incomplete export or predictions not reinjected."
    )
else:
    st.sidebar.success(f"Wazuh ML alerts match the model ({int(ml.sum())} windows).")

view = preds.assign(regles=ref, ml=ml)
tab_compare, tab_threshold, tab_examples = st.tabs(["Comparison", "Threshold", "Examples"])

with tab_compare:
    st.subheader(f"At the chosen threshold ({official:.4f})")
    st.table(pd.DataFrame({
        "Rules only": metrics(label, ref),
        "Rules + ML": metrics(label, ref | ml),
        "ML only": metrics(label, ml),
    }))

    st.subheader("Recall per attack scenario")
    attacks = view[view["label"] == 1].assign(both=lambda d: d["regles"] | d["ml"])
    attacks["scenario"] = attacks["scenario"].replace(SCENARIOS)
    flags = attacks.groupby("scenario")[["regles", "both", "ml"]]
    recall = flags.mean().mul(100).round(1).set_axis(CONFIGS, axis=1)
    long = recall.reset_index().melt("scenario", var_name="Detection", value_name="Recall (%)")
    st.altair_chart(
        alt.Chart(long).mark_bar().encode(
            x=alt.X("scenario:N", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=False, labelExpr="split(datum.label, ' ')")),
            xOffset=alt.XOffset("Detection:N", sort=CONFIGS),
            y=alt.Y("Recall (%):Q", scale=alt.Scale(domain=[0, 100])),
            color=alt.Color("Detection:N", sort=CONFIGS, legend=alt.Legend(orient="top", title=None)),
            tooltip=["scenario", "Detection", "Recall (%)"],
        ),
        width="stretch",
    )
    counts = flags.sum().set_axis(CONFIGS, axis=1)
    counts["Suspicious windows"] = attacks.groupby("scenario").size()
    st.caption("Detected windows per scenario")
    st.dataframe(counts.rename_axis("Scenario"))

with tab_threshold:
    thr = st.slider("Model threshold", 0.0, 1.0, float(official), 0.0005, format="%.4f")
    st.caption(f"Exploration only: the official threshold stays {official:.4f}, chosen on validation.")
    current = preds["score"] >= thr
    st.table(pd.DataFrame({
        name: {"Windows in alert": str(int(a.sum())), **metrics(label, a)}
        for name, a in [("Rules + ML", ref | current), ("ML only", current)]
    }))

    curve = []
    for i in range(1, 100):
        a = ref | (preds["score"] >= i / 100)
        curve.append({"Threshold": i / 100, "False alerts": int((a & (label == 0)).sum()),
                      "Missed": int((~a & (label == 1)).sum())})
    st.write("Effect of the threshold on Rules + ML")
    st.line_chart(pd.DataFrame(curve).set_index("Threshold"))

with tab_examples:
    choices = {
        "Seen by ML, not by the rules": ml & ~ref & (label == 1),
        "Seen by the rules, not by ML": ref & ~ml & (label == 1),
        "Missed by both": ~ref & ~ml & (label == 1),
        "ML false alerts": ml & (label == 0),
        "Rule false alerts": ref & (label == 0),
        "Detected by both": ref & ml & (label == 1),
    }
    choice = st.selectbox("Cases to examine", list(choices))
    cols = ["window_id", "scenario", "label", "score", "ml", "regles"]
    selected = view.loc[choices[choice], cols].sort_values("score", ascending=False)
    st.write(f"{len(selected)} windows")
    st.dataframe(
        selected.assign(
            scenario=selected["scenario"].replace(SCENARIOS),
            label=selected["label"].map({1: "Suspicious", 0: "Normal"}),
        ),
        hide_index=True,
        column_config={
            "window_id": "Window", "scenario": "Scenario", "label": "Ground truth",
            "score": st.column_config.NumberColumn("ML score", format="%.3f"),
            "ml": "ML alert", "regles": "Rule alert",
        },
    )

    if not selected.empty:
        chosen = st.selectbox("Window to inspect", selected["window_id"])
        row = selected[selected["window_id"] == chosen].iloc[0]
        fired = sorted(alerts.loc[(alerts["window_id"] == chosen) & (alerts["rule"] != ML_RULE), "rule"])
        c1, c2, c3 = st.columns(3)
        c1.metric("Ground truth", "Suspicious" if row["label"] == 1 else "Normal")
        c2.metric("ML score", f"{row['score']:.3f}", "alert" if row["ml"] else "no alert",
                  delta_color="off", delta_arrow="off")
        c3.metric("Rules fired", ", ".join(fired) or "none")

        events = load_events()
        if events is None:
            st.info("data/events.jsonl not found: original logs not shown.")
        else:
            logs = events[events["window_id"] == chosen]
            st.write(
                f"Original logs: {len(logs)} events, "
                f"{volume(logs['bytes'].sum())}, {int((logs['status_code'] == 403).sum())} denials (403)"
            )
            st.dataframe(
                logs[["event_time", "action", "bucket", "object_key", "bytes", "status_code", "src_ip"]],
                hide_index=True,
            )