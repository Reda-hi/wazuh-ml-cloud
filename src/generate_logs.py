#!/usr/bin/env python3
"""Ahmed Rida - Simulated object-storage access logs + window labels (deterministic).

Usage:
    python src/generate_logs.py --out data

Outputs (in --out):
    events.jsonl          access logs, contract format, NO label information
    labels.csv            one row per 5-minute window containing >= 1 event
    attack_manifest.csv   QA / error analysis only (episodes, styles). Never sent to Wazuh.

Only the standard library is used. Randomness comes from random.Random streams
derived from the seed (42), so two runs give byte-identical files.
"""
import argparse
import csv
import json
import math
import random
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    N_DAYS, SEED, SPLIT_DAYS, START_DATE, all_days, day_index, format_event_time,
    split_of, window_id, window_start_iso,
)

BUCKETS = ["backups", "clients-pii", "logs", "public-assets"]
ACTIONS = ["GetObject", "ListBucket", "PutObject", "DeleteObject"]
START_EPOCH = int(START_DATE.timestamp())
DAY = 86400

# Global volume knob, calibrated so the full dataset has about 60,000 events.
BASELINE_SCALE = 1.0


# --------------------------------------------------------------------------- #
# Account profiles (legitimate baseline)
# --------------------------------------------------------------------------- #
def _shape(kind):
    if kind == "flat":
        w = [1.0] * 24
    else:  # business hours, UTC
        w = [0.03] * 24
        for h in range(7, 20):
            w[h] = 1.0 if 9 <= h <= 17 else 0.5
    s = sum(w)
    return [x / s for x in w]


SHAPES = {"flat": _shape("flat"), "business": _shape("business")}

# rate = mean events/day on a weekday; weekend = multiplier on weekends
# get/put = (mu, sigma) of lognormal(bytes)
ACCOUNTS = {
    "svc-web": dict(ip="10.10.10.11", rate=800, shape="business", weekend=0.7,
                    buckets={"public-assets": 0.9, "logs": 0.1},
                    actions={"GetObject": 0.93, "PutObject": 0.04, "ListBucket": 0.02, "DeleteObject": 0.01},
                    get=(10.5, 1.2), put=(10.5, 1.0)),
    "svc-backup": dict(ip="10.10.10.30", rate=40, shape="flat", weekend=1.0,
                       buckets={"backups": 1.0},
                       actions={"ListBucket": 0.5, "PutObject": 0.3, "GetObject": 0.2},
                       get=(12.0, 1.0), put=(12.5, 1.0)),
    "svc-analytics": dict(ip="10.10.10.41", rate=250, shape="business", weekend=0.2,
                          buckets={"logs": 0.8, "public-assets": 0.2},
                          actions={"GetObject": 0.92, "ListBucket": 0.06, "PutObject": 0.02},
                          get=(13.5, 1.0), put=(12.0, 1.0)),
    "svc-etl": dict(ip="10.10.10.52", rate=450, shape="flat", weekend=0.8,
                    buckets={"logs": 0.6, "backups": 0.4},
                    actions={"GetObject": 0.5, "PutObject": 0.42, "ListBucket": 0.07, "DeleteObject": 0.01},
                    get=(14.0, 1.0), put=(14.0, 1.0)),
    "svc-logging": dict(ip="10.10.10.63", rate=700, shape="flat", weekend=1.0,
                        buckets={"logs": 1.0},
                        actions={"PutObject": 0.9, "ListBucket": 0.05, "GetObject": 0.05},
                        get=(13.0, 0.8), put=(13.0, 0.8)),
    "svc-billing": dict(ip="10.10.10.74", rate=150, shape="business", weekend=0.15,
                        buckets={"clients-pii": 1.0},
                        actions={"GetObject": 0.88, "PutObject": 0.1, "ListBucket": 0.02},
                        get=(10.0, 0.8), put=(10.5, 0.8)),
    "svc-reporting": dict(ip="10.10.10.85", rate=200, shape="business", weekend=0.2,
                          buckets={"clients-pii": 0.6, "logs": 0.4},
                          actions={"GetObject": 0.9, "ListBucket": 0.08, "PutObject": 0.02},
                          get=(11.0, 1.0), put=(11.0, 1.0), partner_ip_prob=0.02),
    "svc-monitor": dict(ip="10.10.10.96", rate=150, shape="flat", weekend=1.0,
                        buckets={"backups": 1.0, "clients-pii": 1.0, "logs": 1.0, "public-assets": 1.0},
                        actions={"ListBucket": 0.85, "GetObject": 0.15},
                        get=(9.0, 0.6), put=(9.0, 0.6)),
}


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def poisson(rng, lam):
    if lam <= 0:
        return 0
    if lam < 30:
        limit, k, p = math.exp(-lam), 0, 1.0
        while True:
            p *= rng.random()
            if p <= limit:
                return k
            k += 1
    return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))


def wchoice(rng, weights):
    return rng.choices(list(weights), weights=list(weights.values()))[0]


def build_catalog(days):
    dates = [d.strftime("%Y-%m-%d") for d in days]
    return {
        "backups": ([f"db/{d}.sql.gz" for d in dates] + [f"files/{d}.tar.gz" for d in dates]
                    + [f"archive/old-{n:03d}.tar.gz" for n in range(1, 41)]),
        "clients-pii": [f"customers/cust_{n:05d}.json" for n in range(1, 1201)],
        "logs": [f"app/{d}/part-{h:04d}.log.gz" for d in dates for h in range(24)],
        "public-assets": ([f"img/{n}.png" for n in range(1, 301)]
                          + ["css/app.css", "js/bundle.js", "index.html"]),
    }


def skewed_key(rng, keys):
    return keys[int(len(keys) * rng.random() ** 2)]


def distinct_keys(rng, keys, n):
    if n <= len(keys):
        return rng.sample(keys, n)
    return rng.sample(keys, len(keys)) + [rng.choice(keys) for _ in range(n - len(keys))]


def draw_status(rng, action, p403=0.008, p404=0.02):
    r = rng.random()
    if r < p403:
        return 403
    if action in ("GetObject", "DeleteObject") and r < p403 + p404:
        return 404
    return 200


def status_dist(rng, p403, p404):
    r = rng.random()
    return 403 if r < p403 else (404 if r < p403 + p404 else 200)


def draw_bytes(rng, action, status, mu, sigma):
    if status != 200 or action == "DeleteObject":
        return 0
    if action == "ListBucket":
        return rng.randint(400, 6000)
    return max(1, int(rng.lognormvariate(mu, sigma)))


def draw_ip(rng, cfg):
    r = rng.random()
    if cfg.get("partner_ip_prob") and r < cfg["partner_ip_prob"]:
        return f"203.0.113.{rng.randint(10, 40)}"   # legitimate partner VPN
    if r > 0.99:
        return f"10.10.20.{rng.randint(10, 40)}"    # legitimate secondary host
    return cfg["ip"]


def ev(rng, ts, name, action, bucket, key, mu, sigma, ip, scen, status=None):
    """Return (epoch, record, scenario_tag). The tag is internal and never written to the logs."""
    if status is None:
        status = draw_status(rng, action)
    rec = {
        "log_source": "cloudsim-s3",
        "event_time": format_event_time(_dt(ts)),
        "account": name,
        "action": action,
        "bucket": bucket,
        "object_key": "" if action == "ListBucket" else key,
        "bytes": draw_bytes(rng, action, status, mu, sigma),
        "status_code": status,
        "src_ip": ip,
    }
    return (ts, rec, scen)


def _dt(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def spread(rng, start, dur, n):
    return sorted(start + rng.randrange(dur) for _ in range(n))


# --------------------------------------------------------------------------- #
# Legitimate activity
# --------------------------------------------------------------------------- #
def gen_baseline(rng, catalog):
    out = []
    for d in range(N_DAYS):
        day0 = START_EPOCH + d * DAY
        weekend = (START_DATE + timedelta(days=d)).weekday() >= 5
        for name, cfg in ACCOUNTS.items():
            factor = cfg["weekend"] if weekend else 1.0
            shape = SHAPES[cfg["shape"]]
            for h in range(24):
                n = poisson(rng, BASELINE_SCALE * cfg["rate"] * factor * shape[h])
                for _ in range(n):
                    ts = day0 + h * 3600 + rng.randrange(3600)
                    action = wchoice(rng, cfg["actions"])
                    bucket = wchoice(rng, cfg["buckets"])
                    mu, sg = cfg["put"] if action == "PutObject" else cfg["get"]
                    out.append(ev(rng, ts, name, action, bucket, skewed_key(rng, catalog[bucket]),
                                  mu, sg, draw_ip(rng, cfg), "normal"))
    return out


def noisy_profiles(rng, catalog, d):
    """Benign activity that looks like an attack (hard negatives)."""
    out = []
    day0 = START_EPOCH + d * DAY
    date = (START_DATE + timedelta(days=d))
    ds = date.strftime("%Y-%m-%d")
    wd = date.weekday()

    # 1. Nightly backup (daily): big uploads + verification reads, 02:00 UTC.
    cfg = ACCOUNTS["svc-backup"]
    start, dur, n = day0 + 7200 + rng.randrange(1200), rng.randint(3600, 5400), rng.randint(250, 350)
    for ts in spread(rng, start, dur, n):
        r = rng.random()
        if r < 0.85:
            out.append(ev(rng, ts, "svc-backup", "PutObject", "backups",
                          rng.choice([f"db/{ds}.sql.gz", f"files/{ds}.tar.gz"]), 19.0, 0.5, cfg["ip"], "normal"))
        elif r < 0.95:
            out.append(ev(rng, ts, "svc-backup", "ListBucket", "backups", "", 0, 0, cfg["ip"], "normal"))
        else:
            out.append(ev(rng, ts, "svc-backup", "GetObject", "backups",
                          rng.choice([f"db/{ds}.sql.gz", f"files/{ds}.tar.gz"]), 17.0, 0.6, cfg["ip"], "normal"))

    # 2. Weekly restore test (Saturdays, 04:00 UTC): a few very large reads by the backup account.
    if wd == 5:
        start = day0 + 4 * 3600 + rng.randrange(1800)
        for ts in spread(rng, start, 900, rng.randint(8, 15)):
            out.append(ev(rng, ts, "svc-backup", "GetObject", "backups", rng.choice(catalog["backups"]),
                          20.7, 0.4, cfg["ip"], "normal", status=200))

    # 3. Analytics batch (weekdays, ~14:00 UTC): hundreds of reads in ~40 minutes.
    if wd < 5:
        cfg = ACCOUNTS["svc-analytics"]
        start, dur, n = day0 + 14 * 3600 + rng.randrange(1800), rng.randint(1800, 2700), rng.randint(500, 700)
        keys = distinct_keys(rng, catalog["logs"], n)
        for ts, key in zip(spread(rng, start, dur, n), keys):
            out.append(ev(rng, ts, "svc-analytics", "GetObject", "logs", key, 14.5, 0.8, cfg["ip"], "normal"))

    # 4. Month-end billing peak (2026-11-30 in validation, 2026-12-01 in test): ~1,500 reads in 3 h.
    #    Every other Monday a smaller weekly invoicing run (~400 reads) exists in all splits.
    if ds in ("2026-11-30", "2026-12-01") or wd == 0:
        cfg = ACCOUNTS["svc-billing"]
        big = ds in ("2026-11-30", "2026-12-01")
        start = day0 + (9 if big else 10) * 3600 + rng.randrange(1800)
        dur, n = (10800, rng.randint(1400, 1600)) if big else (rng.randint(2400, 3600), rng.randint(350, 450))
        keys = distinct_keys(rng, catalog["clients-pii"], n)
        for ts, key in zip(spread(rng, start, dur, n), keys):
            out.append(ev(rng, ts, "svc-billing", "GetObject", "clients-pii", key, 10.3, 0.7, cfg["ip"], "normal"))

    # 5. Friday weekly report (17:00 UTC): ~300 reads in ~40 minutes.
    if wd == 4:
        cfg = ACCOUNTS["svc-reporting"]
        start, dur, n = day0 + 17 * 3600 + rng.randrange(900), rng.randint(2100, 2700), rng.randint(280, 340)
        for ts in spread(rng, start, dur, n):
            bucket = "clients-pii" if rng.random() < 0.6 else "logs"
            out.append(ev(rng, ts, "svc-reporting", "GetObject", bucket, skewed_key(rng, catalog[bucket]),
                          11.0, 1.0, draw_ip(rng, cfg), "normal"))

    # 6. Permission glitches (1-2 per day): a short burst of 403 from a legitimate account.
    for _ in range(rng.randint(1, 2)):
        name = rng.choice(list(ACCOUNTS))
        cfg = ACCOUNTS[name]
        start = day0 + rng.randint(6, 21) * 3600 + rng.randrange(3600)
        for ts in spread(rng, start, rng.randint(40, 120), rng.randint(6, 14)):
            bucket = wchoice(rng, cfg["buckets"])
            action = "PutObject" if name == "svc-logging" else "GetObject"
            out.append(ev(rng, ts, name, action, bucket, skewed_key(rng, catalog[bucket]),
                          10.0, 1.0, cfg["ip"], "normal", status=403))
    return out


# --------------------------------------------------------------------------- #
# Malicious scenarios
# --------------------------------------------------------------------------- #
# (scenario, style, (episodes in train, val, test)). Every scenario/style appears in every split.
EPISODE_PLAN = [
    ("mass_download", "burst", (11, 4, 4)),
    ("mass_download", "low_and_slow", (11, 4, 4)),
    ("bucket_enumeration", "loud", (8, 3, 3)),
    ("bucket_enumeration", "quiet", (8, 3, 3)),
    ("off_hours_access", "standard", (13, 4, 4)),
    ("compromised_account", "standard", (14, 5, 5)),
]


def gen_episode(rng, catalog, scenario, style, d):
    day0 = START_EPOCH + d * DAY
    out = []

    if scenario == "mass_download" and style == "burst":
        # Many reads in a few minutes: visible to a count-based rule.
        name = rng.choice(["svc-analytics", "svc-reporting", "svc-etl", "svc-billing", "svc-web"])
        start = day0 + rng.randint(9, 18) * 3600 + rng.randrange(3600)
        dur = rng.randint(10, 20) * 60
        n = int(dur * rng.uniform(0.18, 0.40))
        bucket = "clients-pii" if rng.random() < 0.7 else "backups"
        mu, sg = (11.5, 0.8) if bucket == "clients-pii" else (18.5, 0.6)
        keys = distinct_keys(rng, catalog[bucket], n)
        for ts, key in zip(spread(rng, start, dur, n), keys):
            out.append(ev(rng, ts, name, "GetObject", bucket, key, mu, sg, ACCOUNTS[name]["ip"], scenario,
                          status=status_dist(rng, 0.01, 0.03)))

    elif scenario == "mass_download":  # low_and_slow
        # Few requests but very large objects: invisible to a count rule, visible in bytes.
        name = rng.choice(["svc-etl", "svc-analytics", "svc-reporting"])
        start = day0 + rng.randint(9, 22) * 3600 + rng.randrange(3600)
        dur = rng.randint(15, 25) * 60
        n = int(dur * rng.uniform(0.07, 0.13))
        keys = distinct_keys(rng, catalog["backups"], n)
        for ts, key in zip(spread(rng, start, dur, n), keys):
            out.append(ev(rng, ts, name, "GetObject", "backups", key, 20.8, 0.5, ACCOUNTS[name]["ip"], scenario,
                          status=status_dist(rng, 0.01, 0.02)))

    elif scenario == "bucket_enumeration":
        name = rng.choice([a for a in ACCOUNTS if a != "svc-monitor"])
        start = day0 + rng.randint(8, 22) * 3600 + rng.randrange(3600)
        loud = style == "loud"
        dur = rng.randint(5, 15) * 60 if loud else rng.randint(10, 20) * 60
        n = int(dur * (rng.uniform(0.30, 0.60) if loud else rng.uniform(0.06, 0.10)))
        p_list = 0.55 if loud else 0.70
        p403 = 0.45 if loud else 0.40
        for i, ts in enumerate(spread(rng, start, dur, n)):
            if rng.random() < p_list:
                out.append(ev(rng, ts, name, "ListBucket", BUCKETS[i % 4], "", 0, 0, ACCOUNTS[name]["ip"],
                              scenario, status=403 if rng.random() < p403 else 200))
            else:
                b = rng.choice(BUCKETS)
                r = rng.random()
                st = 403 if r < 0.5 else (404 if r < 0.8 else 200)
                out.append(ev(rng, ts, name, "GetObject", b, rng.choice(catalog[b]), 10.0, 1.0,
                              ACCOUNTS[name]["ip"], scenario, status=st))

    elif scenario == "off_hours_access":
        # The account's usual buckets and IP, but at night (00:00-05:00 UTC).
        name = rng.choice(["svc-analytics", "svc-billing", "svc-reporting"])
        cfg = ACCOUNTS[name]
        start = day0 + rng.randint(0, 4) * 3600 + rng.randrange(3600)
        dur = rng.randint(10, 25) * 60
        n = int(dur * rng.uniform(0.10, 0.20))
        for ts in spread(rng, start, dur, n):
            action = "GetObject" if rng.random() < 0.9 else "ListBucket"
            bucket = wchoice(rng, cfg["buckets"])
            out.append(ev(rng, ts, name, action, bucket, skewed_key(rng, catalog[bucket]),
                          cfg["get"][0], cfg["get"][1], cfg["ip"], scenario))

    elif scenario == "compromised_account":
        # Unusual source address + buckets the account never touches.
        name = rng.choice(["svc-web", "svc-logging", "svc-analytics", "svc-billing", "svc-reporting", "svc-etl"])
        cfg = ACCOUNTS[name]
        unusual = [b for b in BUCKETS if b not in cfg["buckets"]]
        ip = rng.choice([f"203.0.113.{rng.randint(41, 90)}", f"198.51.100.{rng.randint(10, 90)}"])
        start = day0 + rng.randint(8, 20) * 3600 + rng.randrange(3600)
        dur = rng.randint(10, 25) * 60
        n = int(dur * rng.uniform(0.08, 0.17))
        acts = {"GetObject": 0.75, "ListBucket": 0.15, "PutObject": 0.08, "DeleteObject": 0.02}
        for ts in spread(rng, start, dur, n):
            action = wchoice(rng, acts)
            bucket = rng.choice(unusual)
            out.append(ev(rng, ts, name, action, bucket, skewed_key(rng, catalog[bucket]), 13.0, 1.2, ip, scenario,
                          status=status_dist(rng, 0.20, 0.10)))
    else:
        raise ValueError((scenario, style))
    return out


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def generate(out_dir, seed=SEED):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    catalog = build_catalog(all_days())

    events = gen_baseline(random.Random(f"{seed}:baseline"), catalog)
    rng_n = random.Random(f"{seed}:noisy")
    for d in range(N_DAYS):
        events += noisy_profiles(rng_n, catalog, d)

    rng_a = random.Random(f"{seed}:attacks")
    manifest, n_ep = [], 0
    for scenario, style, counts in EPISODE_PLAN:
        for split, cnt in zip(("train", "val", "test"), counts):
            for _ in range(cnt):
                d = rng_a.choice(list(SPLIT_DAYS[split]))
                ep = gen_episode(rng_a, catalog, scenario, style, d)
                n_ep += 1
                ts_list = [e[0] for e in ep]
                manifest.append({
                    "episode_id": f"E{n_ep:03d}", "scenario": scenario, "style": style, "split": split,
                    "account": ep[0][1]["account"],
                    "start": format_event_time(_dt(min(ts_list))), "end": format_event_time(_dt(max(ts_list))),
                    "n_events": len(ep),
                })
                events += ep

    events.sort(key=lambda e: (e[0], e[1]["account"], e[1]["action"], e[1]["bucket"],
                               e[1]["object_key"], e[1]["bytes"], e[1]["src_ip"]))

    # logs (no label information whatsoever)
    with open(out_dir / "events.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for _, rec, _ in events:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # labels at window level, computed with the shared window_id function
    windows = {}
    for _, rec, scen in events:
        wid = window_id(rec["account"], rec["event_time"])
        w = windows.setdefault(wid, {"account": rec["account"],
                                     "start": window_start_iso(rec["event_time"]), "mal": Counter()})
        if scen != "normal":
            w["mal"][scen] += 1
    rows = []
    for wid, w in windows.items():
        if w["mal"]:
            scenario = sorted(w["mal"].items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            label = 1
        else:
            scenario, label = "normal", 0
        rows.append((w["start"], w["account"], wid, label, scenario))
    rows.sort(key=lambda r: (r[0], r[1]))
    with open(out_dir / "labels.csv", "w", encoding="utf-8", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["window_id", "account", "window_start", "label", "scenario"])
        for start, account, wid, label, scenario in rows:
            wr.writerow([wid, account, start, label, scenario])

    manifest.sort(key=lambda m: m["start"])
    with open(out_dir / "attack_manifest.csv", "w", encoding="utf-8", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(manifest[0]), lineterminator="\n")
        wr.writeheader()
        wr.writerows(manifest)

    n_pos = sum(r[3] for r in rows)
    return {"events": len(events), "windows": len(rows), "positive_windows": n_pos,
            "positive_rate": n_pos / len(rows), "episodes": len(manifest)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data")
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()
    s = generate(args.out, args.seed)
    print(f"events={s['events']}  windows={s['windows']}  positive_windows={s['positive_windows']} "
          f"({s['positive_rate']:.2%})  episodes={s['episodes']}")


if __name__ == "__main__":
    main()
