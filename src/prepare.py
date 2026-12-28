"""prepare.py - events -> one row per (account, 5-minute window): features + label + split.

Usage (from the repo root):
    python src/prepare.py --events data/events.jsonl --labels data/labels.csv --out data/features.csv

Everything is computed from event_time (UTC), never from the Wazuh timestamp.
Only information available at the END of each window is used (history only).
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from common import window_id, split_of, OFF_HOURS_START, OFF_HOURS_END

FEATURES = [
    "n_requests", "log_bytes", "n_objects", "n_buckets", "rate_403",
    "offhours_share", "n_list", "n_ips", "n_rare_ip", "n_rare_bucket",
    "bytes_vs_hist", "hour_sin", "hour_cos",
]
META = ["window_id", "account", "window_start", "split"]


def load_events(path):
    """Read events from the JSONL file (Ahmed Rida) or from a CSV exported by extract.py (Wazuh).
    Always returns the same columns: event_time, account, action, bucket,
    object_key, bytes, status_code, src_ip."""
    path = Path(path)
    if path.suffix == ".jsonl":
        with open(path) as f:
            ev = pd.DataFrame([json.loads(line) for line in f if line.strip()])
    else:
        ev = pd.read_csv(path)
        ev.columns = [c.replace("data.", "") for c in ev.columns]  # Wazuh CSV prefixes fields with "data."
    ev["object_key"] = ev["object_key"].fillna("").astype(str)
    ev["bytes"] = ev["bytes"].fillna(0)
    return ev


RARE_THR = 0.01     # share of the account's past events below which an IP/bucket is "rare"
MIN_HIST = 200      # minimum past events for the account before the flag can fire (warm-up)


def rare_flags(ev, col):
    """1 if the event's (account, col) value was rare (<RARE_THR of the account's events)
    in PREVIOUS DAYS only. Causal: nothing from the current day or the future is used."""
    ev = ev.reset_index(drop=True)
    day = ev["window_start"].dt.floor("D")
    flag = np.zeros(len(ev), dtype=int)
    for d in sorted(day.unique()):
        past = ev[day < d]
        if past.empty:
            continue
        tot = past.groupby("account").size()
        cnt = past.groupby(["account", col]).size()
        idx = np.where(day == d)[0]
        acc = ev.loc[idx, "account"]
        c = np.array([cnt.get((a, v), 0) for a, v in zip(acc, ev.loc[idx, col])])
        t = acc.map(tot).fillna(0).to_numpy()
        flag[idx] = ((t >= MIN_HIST) & (c / np.maximum(t, 1) < RARE_THR)).astype(int)
    return flag


def build_features(ev):
    ev = ev.copy()
    ev["event_time"] = pd.to_datetime(ev["event_time"], utc=True)
    ev = ev.sort_values("event_time").reset_index(drop=True)

    # window id from the SHARED function; window_start computed vectorised, then cross-checked
    ev["window_start"] = ev["event_time"].dt.floor("5min")
    ev["window_id"] = [window_id(a, t) for a, t in zip(ev["account"], ev["event_time"])]
    check = ev["window_id"].str.split("@").str[1] == ev["window_start"].dt.strftime("%Y-%m-%dT%H:%M")
    assert check.all(), "window_start does not match common.window_id"

    h = ev["event_time"].dt.hour
    ev["offh"] = ((h >= OFF_HOURS_START) | (h < OFF_HOURS_END)).astype(int)  # same definition as common.is_off_hours
    ev["read_bytes"] = ev["bytes"].where(ev["action"] == "GetObject", 0)
    ev["is_403"] = (ev["status_code"] == 403).astype(int)
    ev["is_list"] = (ev["action"] == "ListBucket").astype(int)

    ev = ev.reset_index(drop=True)
    ev["rare_ip"] = rare_flags(ev, "src_ip")
    ev["rare_bucket"] = rare_flags(ev, "bucket")

    g = ev.groupby(["window_id", "account", "window_start"], as_index=False).agg(
        n_requests=("action", "size"),
        bytes_read=("read_bytes", "sum"),
        n_objects=("object_key", lambda s: s[s != ""].nunique()),
        n_buckets=("bucket", "nunique"),
        rate_403=("is_403", "mean"),
        offhours_share=("offh", "mean"),
        n_list=("is_list", "sum"),
        n_ips=("src_ip", "nunique"),
        n_rare_ip=("rare_ip", "sum"),
        n_rare_bucket=("rare_bucket", "sum"),
    ).sort_values(["account", "window_start"]).reset_index(drop=True)

    # bytes compared with the account's PAST average (shifted by one window: the current window is excluded)
    hist = g.groupby("account")["bytes_read"].transform(lambda s: s.shift(1).expanding().mean())
    g["log_bytes"] = np.log1p(g["bytes_read"])
    g["bytes_vs_hist"] = (g["log_bytes"] - np.log1p(hist)).fillna(0.0)

    # hour of day as a cycle (lets the model learn that a 02:00 backup is normal)
    hr = g["window_start"].dt.hour + g["window_start"].dt.minute / 60
    g["hour_sin"] = np.sin(2 * np.pi * hr / 24)
    g["hour_cos"] = np.cos(2 * np.pi * hr / 24)

    g["split"] = [split_of(t) for t in g["window_start"]]
    return g[META + FEATURES + ["bytes_read"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", default="data/events.jsonl")
    ap.add_argument("--labels", default="data/labels.csv", help="omit for scoring-only use")
    ap.add_argument("--out", default="data/features.csv")
    a = ap.parse_args()

    feats = build_features(load_events(a.events))

    if a.labels and Path(a.labels).exists():
        lab = pd.read_csv(a.labels)[["window_id", "label", "scenario"]]
        n0 = len(feats)
        feats = feats.merge(lab, on="window_id", how="left")
        assert len(feats) == n0, "merge changed the number of rows"
        assert feats["label"].notna().all(), "some windows have no label"
        feats["label"] = feats["label"].astype(int)

    feats.to_csv(a.out, index=False)
    print(f"rows={len(feats)} -> {a.out}")
    if "label" in feats:
        print(feats.groupby("split")["label"].agg(rows="size", positives="sum", rate="mean").round(4))


if __name__ == "__main__":
    main()
