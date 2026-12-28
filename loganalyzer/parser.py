import re
from dataclasses import dataclass
from datetime import datetime, timedelta

# "Dec 28 03:12:01" or "2026-12-28T03:12:01.123456+00:00"
LINE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"\S+ sshd(?:-session)?\[\d+\]: (?P<msg>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+")
ACCEPTED = re.compile(r"^Accepted \S+ for (?P<user>.*) from (?P<ip>\S+) port \d+")


@dataclass
class Event:
    time: datetime
    ip: str
    user: str
    success: bool


def parse_time(text, now):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    # syslog leaves out the year, so use the latest one that isn't in the future
    for year in range(now.year, now.year - 9, -1):
        try:
            time = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # feb 29 only exists in some years
        if time <= now + timedelta(days=1):
            return time
    raise ValueError(f"bad timestamp: {text}")


def parse_line(line, now=None):
    """Return the login events in a line, or an empty list if there are none."""
    match = LINE.match(line.strip())
    if not match:
        return []
    msg, count = match["msg"], 1
    repeated = REPEATED.match(msg)
    if repeated:
        count, msg = int(repeated[1]), repeated[2]

    failed = FAILED.match(msg)
    login = failed or ACCEPTED.match(msg)
    if not login:
        return []
    try:
        time = parse_time(match["time"], now or datetime.now())
    except ValueError:
        return []
    return [Event(time, login["ip"], login["user"], not failed)] * count
