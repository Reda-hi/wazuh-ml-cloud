#!/usr/bin/env python3
"""Extract a one-day sample (events + labels) from the full dataset.

Default day: among TRAIN weekdays (so the sample never shows validation/test days), the day whose windows contain the most distinct malicious scenarios
(ties -> most positive windows -> earliest), so the sample includes a broad set of scenarios.

    python src/make_sample.py --data data
    python src/make_sample.py --data data --day 2026-11-25
"""
import argparse
import csv
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import split_of  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--day", default=None, help="YYYY-MM-DD (UTC)")
    args = ap.parse_args()
    d = Path(args.data)

    with open(d / "labels.csv", newline="", encoding="utf-8") as f:
        labels = list(csv.DictReader(f))

    day = args.day
    if day is None:
        scen, pos = defaultdict(set), defaultdict(int)
        for r in labels:
            if r["label"] == "1":
                k = r["window_start"][:10]
                scen[k].add(r["scenario"])
                pos[k] += 1
        weekdays = [k for k in scen if date.fromisoformat(k).weekday() < 5 and split_of(k + 'T00:00:00Z') == 'train']
        day = sorted(weekdays, key=lambda k: (-len(scen[k]), -pos[k], k))[0]

    n_ev = 0
    with open(d / "events.jsonl", encoding="utf-8") as src, \
            open(d / "events_sample.jsonl", "w", encoding="utf-8", newline="\n") as dst:
        for line in src:
            if line.startswith('{"log_source":"cloudsim-s3","event_time":"' + day):
                dst.write(line)
                n_ev += 1

    rows = [r for r in labels if r["window_start"].startswith(day)]
    with open(d / "labels_sample.csv", "w", encoding="utf-8", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(labels[0]), lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)

    pos = sum(r["label"] == "1" for r in rows)
    print(f"sample day={day}  events={n_ev}  windows={len(rows)}  positive_windows={pos}")


if __name__ == "__main__":
    main()
