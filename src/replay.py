"""Rejeu de events.jsonl vers le fichier surveillé par l'agent Wazuh.

Ingestion rapide (entraînement + validation) :
  python3 replay.py --in events.jsonl --out FICHIER --split trainval --rate 200
Rejeu temporel du test, accéléré x30 (5 min -> 10 s) :
  python3 replay.py --in events.jsonl --out FICHIER --split test --speed 30
"""
import argparse, json, time
from datetime import datetime

TEST_START = "2026-12-01"

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--in", dest="src", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--split", choices=["trainval", "test", "all"], required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--rate", type=float, help="événements par seconde")
    g.add_argument("--speed", type=float, help="facteur d'accélération du temps réel")
    a = p.parse_args()

    start = t0 = None
    n = 0
    with open(a.src, encoding="utf-8") as src, open(a.out, "a", encoding="utf-8") as out:
        for line in src:
            line = line.strip()
            if not line:
                continue
            ts = json.loads(line)["event_time"]
            is_test = ts[:10] >= TEST_START
            if (a.split == "test" and not is_test) or (a.split == "trainval" and is_test):
                continue
            t = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            if start is None:
                start, t0 = time.monotonic(), t
                print("Début :", datetime.now().astimezone().isoformat(timespec="seconds"), flush=True)
            due = n / a.rate if a.rate else (t - t0) / a.speed
            wait = start + due - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            out.write(line + "\n")
            out.flush()
            n += 1
            if n % 5000 == 0:
                print(n, "événements, dernier :", ts, flush=True)
    print("Terminé :", n, "événements,", datetime.now().astimezone().isoformat(timespec="seconds"))

if __name__ == "__main__":
    main()
