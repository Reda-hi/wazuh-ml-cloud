#!/usr/bin/env python3
"""Control statistics for the dataset (by account, by day, positive rate, ...).

    python src/dataset_stats.py --data data            # prints + writes data/dataset_stats.md
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import split_of  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--events", default="events.jsonl")
    ap.add_argument("--labels", default="labels.csv")
    ap.add_argument("--out", default="dataset_stats.md")
    args = ap.parse_args()
    d = Path(args.data)

    with open(d / args.events, encoding="utf-8") as f:
        ev = pd.DataFrame([json.loads(line) for line in f])
    lb = pd.read_csv(d / args.labels)
    ev["day"] = ev["event_time"].str[:10]
    lb["day"] = lb["window_start"].str[:10]
    lb["split"] = lb["window_start"].map(split_of)

    parts = []

    def add(title, df):
        parts.append(f"### {title}\n\n{df.to_markdown() if hasattr(df, 'to_markdown') else df.to_string()}\n")

    try:
        import tabulate  # noqa: F401
    except ImportError:  # keep the script usable without the optional dependency
        pd.DataFrame.to_markdown = lambda self, *a, **k: "```\n" + self.to_string() + "\n```"
        pd.Series.to_markdown = lambda self, *a, **k: "```\n" + self.to_string() + "\n```"

    parts.append(f"# Control statistics\n\n- events: **{len(ev)}**\n- windows: **{len(lb)}**\n"
                 f"- positive windows: **{int(lb.label.sum())}** ({lb.label.mean():.2%})\n"
                 f"- period: {ev.event_time.min()} -> {ev.event_time.max()}\n")
    add("Events per account", ev.groupby("account").size().rename("events").to_frame())
    add("Events per day", ev.groupby("day").size().rename("events").to_frame())
    add("Events per action", ev.groupby("action").size().rename("events").to_frame())
    add("Events per bucket", ev.groupby("bucket").size().rename("events").to_frame())
    add("Status codes", ev.groupby("status_code").size().rename("events").to_frame())
    add("GiB read (GetObject, status 200) per account",
        (ev[(ev.action == "GetObject") & (ev.status_code == 200)].groupby("account")["bytes"].sum() / 2**30)
        .round(2).rename("GiB").to_frame())
    g = lb.groupby("day").agg(windows=("label", "size"), positives=("label", "sum"))
    g["rate"] = (g.positives / g.windows).map("{:.2%}".format)
    add("Windows and positive rate per day", g)
    g = lb.groupby("split").agg(windows=("label", "size"), positives=("label", "sum"))
    g["rate"] = (g.positives / g.windows).map("{:.2%}".format)
    add("Windows and positive rate per split (train 15 d / val 5 d / test 5 d)", g)
    add("Positive windows per scenario and split",
        lb[lb.label == 1].pivot_table(index="scenario", columns="split", values="window_id",
                                      aggfunc="count", fill_value=0))
    add("Windows per account", lb.groupby("account").agg(windows=("label", "size"), positives=("label", "sum")))

    text = "\n".join(parts)
    print(text)
    (d / args.out).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
