"""Shared cron parsing, humanization, and next-run estimation helpers."""

from __future__ import annotations

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

MONTH_NAMES = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
DOW_NAMES = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}
DOW_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
SPECIAL_SCHEDULES = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}


def _parse_token(token: str, min_val: int, max_val: int, names: dict[str, int] | None = None, wrap_7: bool = False) -> set[int]:
    token = token.lower().strip()
    if not token:
        return set()

    step = 1
    if "/" in token:
        base, step_str = token.split("/", 1)
        step = max(1, int(step_str))
    else:
        base = token

    def conv(v: str) -> int:
        if names and v in names:
            return names[v]
        num = int(v)
        if wrap_7 and num == 7:
            return 0
        return num

    values: set[int] = set()
    if base == "*":
        values.update(range(min_val, max_val + 1, step))
    elif "-" in base:
        start_s, end_s = base.split("-", 1)
        start, end = conv(start_s), conv(end_s)
        if wrap_7 and end == 0 and start > 0:
            # e.g. 5-7 -> Fri, Sat, Sun
            for x in range(start, 7, step):
                values.add(x)
            values.add(0)
        elif start <= end:
            values.update(range(start, end + 1, step))
        else:
            # wrap-around range
            span = list(range(start, max_val + 1)) + list(range(min_val, end + 1))
            values.update(span[::step])
    else:
        val = conv(base)
        if "/" in token:
            values.update(range(val, max_val + 1, step))
        else:
            values.add(val)

    return {v for v in values if min_val <= v <= max_val}


def parse_field(expr: str, min_val: int, max_val: int, names: dict[str, int] | None = None, wrap_7: bool = False) -> set[int]:
    result: set[int] = set()
    for part in expr.split(","):
        result.update(_parse_token(part, min_val, max_val, names=names, wrap_7=wrap_7))
    return result


def normalize_schedule(schedule: str) -> str:
    s = schedule.strip()
    return SPECIAL_SCHEDULES.get(s.lower(), s)


def compute_next_run(schedule: str, now: datetime | None = None) -> str | None:
    """Compute next ISO-8601 run timestamp for a 5-field cron expression (server local time)."""
    norm = normalize_schedule(schedule)
    if norm.startswith("@reboot"):
        return None
    parts = norm.split()
    if len(parts) != 5:
        return None

    try:
        minutes = parse_field(parts[0], 0, 59)
        hours = parse_field(parts[1], 0, 23)
        dom_any = parts[2] == "*"
        dow_any = parts[4] == "*"
        doms = parse_field(parts[2], 1, 31)
        months = parse_field(parts[3], 1, 12, names=MONTH_NAMES)
        dows = parse_field(parts[4], 0, 6, names=DOW_NAMES, wrap_7=True)
    except Exception:
        return None

    if not (minutes and hours and doms and months and dows):
        return None

    if now is None:
        now = datetime.now().astimezone()
    dt = (now + timedelta(minutes=1)).replace(second=0, microsecond=0)
    limit = dt + timedelta(days=366)

    while dt <= limit:
        if dt.month not in months:
            # jump to first day of next month
            if dt.month == 12:
                dt = dt.replace(year=dt.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                dt = dt.replace(month=dt.month + 1, day=1, hour=0, minute=0)
            continue

        cron_dow = (dt.weekday() + 1) % 7  # Python Mon=0..Sun=6 -> Cron Sun=0..Sat=6
        dom_match = dt.day in doms
        dow_match = cron_dow in dows
        if dom_any and dow_any:
            day_ok = True
        elif dom_any:
            day_ok = dow_match
        elif dow_any:
            day_ok = dom_match
        else:
            day_ok = dom_match or dow_match

        if not day_ok:
            dt = (dt + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if dt.hour not in hours:
            dt = (dt + timedelta(hours=1)).replace(minute=0)
            continue

        if dt.minute not in minutes:
            dt = dt + timedelta(minutes=1)
            continue

        return dt.isoformat()

    return None


def describe_schedule(schedule: str) -> str:
    """Return a concise human-readable description of a cron expression."""
    s = schedule.strip()
    if s.startswith("@"):
        mapping = {
            "@reboot": "On system boot",
            "@hourly": "Every hour",
            "@daily": "Daily at 00:00",
            "@midnight": "Daily at 00:00",
            "@weekly": "Weekly on Sunday at 00:00",
            "@monthly": "Monthly on day 1 at 00:00",
            "@yearly": "Yearly on Jan 1 at 00:00",
            "@annually": "Yearly on Jan 1 at 00:00",
        }
        return mapping.get(s.lower(), s)

    parts = s.split()
    if len(parts) != 5:
        return s

    m, h, dom, mon, dow = parts

    if m.startswith("*/") and h == "*" and dom == "*" and mon == "*" and dow == "*":
        return f"Every {m[2:]} min"
    if m == "0" and h.startswith("*/") and dom == "*" and mon == "*" and dow == "*":
        return f"Every {h[2:]} hours"
    if m.isdigit() and h.startswith("*/") and dom == "*" and mon == "*" and dow == "*":
        return f"Every {h[2:]} hours at :{int(m):02d}"
    if m.isdigit() and h == "*" and dom == "*" and mon == "*" and dow == "*":
        return f"Hourly at :{int(m):02d}"
    if m.isdigit() and h.isdigit() and dom == "*" and mon == "*" and dow == "*":
        return f"Daily at {int(h):02d}:{int(m):02d}"
    if m.isdigit() and h.isdigit() and dom == "*" and mon == "*" and dow.isdigit():
        idx = int(dow) % 7
        return f"Weekly on {DOW_LABELS[idx]} at {int(h):02d}:{int(m):02d}"
    if m.isdigit() and h == "*" and dom == "*" and mon == "*" and dow.isdigit():
        idx = int(dow) % 7
        return f"Hourly on {DOW_LABELS[idx]} at :{int(m):02d}"
    if m.isdigit() and h.isdigit() and dom.isdigit() and mon == "*" and dow == "*":
        return f"Monthly on day {dom} at {int(h):02d}:{int(m):02d}"
    if "-" in m and "/" in m and h == "*" and dom == "*" and mon == "*" and dow == "*":
        rng, step = m.split("/", 1)
        return f"Every {step} min ({rng})"
    if m.isdigit() and h.isdigit() and dom == "*" and mon == "*" and "," in dow:
        days = [DOW_LABELS[int(d) % 7] for d in dow.split(",") if d.isdigit()]
        if days:
            return f"{', '.join(days)} at {int(h):02d}:{int(m):02d}"
    return s
