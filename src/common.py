"""Shared helpers for the whole team (wazuh-ml-cloud).

Everything here is UTC. `window_id` is THE shared function from the interface
contract: Aya, Ghalia and Ayoub must import it instead of re-implementing it.

    from common import window_id
    window_id("svc-backup", "2026-12-15T13:12:41Z")  # -> "svc-backup@2026-12-15T13:10"
"""
from datetime import datetime, timedelta, timezone

SEED = 42
WINDOW_MINUTES = 5

# Dataset period: 25 whole days, UTC (Wed 2026-11-11 .. Sat 2026-12-05).
START_DATE = datetime(2026, 11, 11, tzinfo=timezone.utc)
N_DAYS = 25

# Chronological 60/20/20 split by whole days (15 / 5 / 5 days).
SPLIT_DAYS = {
    "train": range(0, 15),   # 2026-11-11 .. 2026-11-25 (Wed .. Wed)
    "val": range(15, 20),    # 2026-11-26 .. 2026-11-30 (Thu .. Mon, month-end)
    "test": range(20, 25),   # 2026-12-01 .. 2026-12-05 (Tue .. Sat, month-start, a Friday, a Saturday)
}

# "Off hours" definition shared by everybody (UTC): [20:00, 24:00) and [00:00, 06:00).
OFF_HOURS_START = 20
OFF_HOURS_END = 6


def parse_event_time(value):
    """Parse an event_time string (…Z, +00:00 or naive) into an aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_event_time(dt):
    return parse_event_time(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def window_start(event_time):
    """Start of the 5-minute window (minutes floored to a multiple of 5), as UTC datetime."""
    dt = parse_event_time(event_time)
    return dt.replace(minute=dt.minute - dt.minute % WINDOW_MINUTES, second=0, microsecond=0)


def window_start_iso(event_time):
    return window_start(event_time).strftime("%Y-%m-%dT%H:%M:00Z")


def window_id(account, event_time):
    """Contract format: account@YYYY-MM-DDTHH:MM (minutes floored to 5, UTC)."""
    return f"{account}@{window_start(event_time):%Y-%m-%dT%H:%M}"


def is_off_hours(event_time):
    h = parse_event_time(event_time).hour
    return h >= OFF_HOURS_START or h < OFF_HOURS_END


def day_index(event_time):
    return (parse_event_time(event_time).date() - START_DATE.date()).days


def split_of(event_time):
    d = day_index(event_time)
    for name, days in SPLIT_DAYS.items():
        if d in days:
            return name
    return "out_of_range"


def all_days():
    return [START_DATE + timedelta(days=i) for i in range(N_DAYS)]
