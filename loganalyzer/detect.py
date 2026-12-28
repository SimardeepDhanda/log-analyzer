from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass
class Alert:
    ip: str
    first: datetime
    last: datetime
    failures: int = 0
    users: set = field(default_factory=set)
    logged_in_as: set = field(default_factory=set)


def find_brute_force(events, threshold=5, window=timedelta(minutes=10)):
    """Flag ips with at least `threshold` failed logins inside `window`.

    A later successful login from a flagged ip is recorded on its alert,
    since that may mean a password was guessed.
    """
    recent = defaultdict(deque)
    alerts = {}
    for event in sorted(events, key=lambda e: e.time):
        alert = alerts.get(event.ip)
        if event.success:
            if alert:
                alert.logged_in_as.add(event.user)
            continue

        if alert:
            new = [event]
        else:
            queue = recent[event.ip]
            queue.append(event)
            while event.time - queue[0].time > window:
                queue.popleft()
            if len(queue) < threshold:
                continue
            alert = alerts[event.ip] = Alert(event.ip, queue[0].time, event.time)
            new = queue

        alert.failures += len(new)
        alert.users.update(e.user for e in new)
        alert.last = event.time
    return sorted(alerts.values(), key=lambda a: a.failures, reverse=True)
