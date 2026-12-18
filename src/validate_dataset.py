#!/usr/bin/env python3
"""Check the dataset against the interface contract. Exit code 1 if any check fails.

    python src/validate_dataset.py --data data
    python src/validate_dataset.py --data data --determinism    # also runs the generator twice
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import N_DAYS, is_off_hours, split_of, window_id, window_start_iso  # noqa: E402,F401

FIELDS = ["log_source", "event_time", "account", "action", "bucket", "object_key", "bytes", "status_code", "src_ip"]
ACTIONS = {"GetObject", "ListBucket", "PutObject", "DeleteObject"}
BUCKETS = {"backups", "clients-pii", "logs", "public-assets"}
SCENARIOS = {"mass_download", "bucket_enumeration", "off_hours_access", "compromised_account"}
TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
LEAK_WORDS = ["mass_download", "bucket_enumeration", "off_hours_access", "compromised", "attack", "malicious",
              "exfil", "label", "scenario"]

errors, warnings = [], []


def check(cond, msg):
    if not cond:
        errors.append(msg)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate(events_path, labels_path, expected_days=N_DAYS):
    windows, accounts, prev, n = Counter(), set(), "", 0
    with open(events_path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            n += 1
            low = line.lower()
            check(not any(w in low for w in LEAK_WORDS), f"line {i}: possible label leakage")
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                errors.append(f"line {i}: invalid JSON")
                continue
            check(list(r) == FIELDS, f"line {i}: fields differ from the contract")
            check(r.get("log_source") == "cloudsim-s3", f"line {i}: log_source")
            check(bool(TIME_RE.match(str(r.get("event_time")))), f"line {i}: event_time format")
            check(r.get("action") in ACTIONS, f"line {i}: action")
            check(r.get("bucket") in BUCKETS, f"line {i}: bucket")
            check(r.get("status_code") in (200, 403, 404), f"line {i}: status_code")
            check(isinstance(r.get("bytes"), int) and r["bytes"] >= 0, f"line {i}: bytes")
            check(isinstance(r.get("object_key"), str), f"line {i}: object_key")
            try:
                ipaddress.IPv4Address(r.get("src_ip"))
            except Exception:
                errors.append(f"line {i}: src_ip")
            check(r.get("event_time", "") >= prev, f"line {i}: events not sorted by event_time")
            prev = r.get("event_time", "")
            accounts.add(r.get("account"))
            if len(errors) > 20:
                break
            windows[window_id(r["account"], r["event_time"])] += 1
    check(len(accounts) == 8, f"expected 8 accounts, found {len(accounts)}")
    check(all(a and " " not in a and "@" not in a for a in accounts), "account names must not contain '@' or spaces")

    with open(labels_path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        check(rd.fieldnames == ["window_id", "account", "window_start", "label", "scenario"], "labels.csv header")
        rows = list(rd)
    ids = [r["window_id"] for r in rows]
    check(len(ids) == len(set(ids)), "duplicate window_id in labels.csv")
    check(set(ids) == set(windows), f"labels.csv and events disagree on windows "
          f"(labels-only={len(set(ids) - set(windows))}, events-only={len(set(windows) - set(ids))})")
    for r in rows:
        check(r["label"] in ("0", "1"), f"{r['window_id']}: label")
        check((r["label"] == "0") == (r["scenario"] == "normal"), f"{r['window_id']}: label/scenario mismatch")
        check(r["scenario"] == "normal" or r["scenario"] in SCENARIOS, f"{r['window_id']}: unknown scenario")
        check(r["window_id"] == f"{r['account']}@{r['window_start'][:16]}", f"{r['window_id']}: id/start mismatch")
        check(r["window_start"] == window_start_iso(r["window_start"]), f"{r['window_id']}: window_start not floored")

    pos = [r for r in rows if r["label"] == "1"]
    rate = len(pos) / max(1, len(rows))
    if expected_days == N_DAYS:
        if not 0.01 <= rate <= 0.02:
            warnings.append(f"positive rate {rate:.2%} outside the 1-2% target")
        for split in ("train", "val", "test"):
            sw = [r for r in rows if split_of(r["window_start"]) == split]
            sr = sum(r["label"] == "1" for r in sw) / max(1, len(sw))
            if not 0.01 <= sr <= 0.02:
                warnings.append(f"positive rate in {split}: {sr:.2%} outside the 1-2% target")
        for split in ("train", "val", "test"):
            for s in sorted(SCENARIOS):
                k = sum(1 for r in pos if r["scenario"] == s and split_of(r["window_start"]) == split)
                if k == 0:
                    errors.append(f"scenario {s} has no positive window in {split}")
    return n, len(rows), len(pos), rate


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--events", default="events.jsonl")
    ap.add_argument("--labels", default="labels.csv")
    ap.add_argument("--determinism", action="store_true")
    ap.add_argument("--sample", action="store_true", help="validate events_sample/labels_sample (1 day)")
    args = ap.parse_args()
    d = Path(args.data)
    ev, lb = (("events_sample.jsonl", "labels_sample.csv") if args.sample else (args.events, args.labels))
    n, w, p, rate = validate(d / ev, d / lb, expected_days=1 if args.sample else N_DAYS)
    print(f"events={n} windows={w} positive_windows={p} ({rate:.2%})")

    if args.determinism:
        from generate_logs import generate
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            generate(a)
            generate(b)
            for name in ("events.jsonl", "labels.csv", "attack_manifest.csv"):
                same = sha(Path(a) / name) == sha(Path(b) / name)
                check(same, f"{name}: two runs differ")
                if not args.sample:
                    check(sha(Path(a) / name) == sha(d / name),
                          f"{name}: data/ differs from a fresh run (regenerate the dataset)")
                print(f"determinism {name}: {'OK' if same else 'FAIL'}  {sha(Path(a) / name)[:16]}")

    for w_ in warnings:
        print("WARNING:", w_)
    for e in errors[:30]:
        print("ERROR:", e)
    print("RESULT:", "FAILED" if errors else "OK")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
