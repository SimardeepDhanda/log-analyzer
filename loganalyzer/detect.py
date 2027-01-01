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


@dataclass
class TargetedUser:
    user: str
    first: datetime
    last: datetime
    ips: set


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


def find_targeted_users(events, min_ips=5, window=timedelta(hours=1)):
    """Flag users with failed logins from at least `min_ips` ips inside `window`.

    This catches attacks spread over many ips, where each one stays under
    the brute force threshold.
    """
    recent = defaultdict(deque)
    targets = {}
    for event in sorted(events, key=lambda e: e.time):
        if event.success:
            continue
        queue = recent[event.user]
        queue.append(event)
        while event.time - queue[0].time > window:
            queue.popleft()
        ips = {e.ip for e in queue}
        if len(ips) < min_ips:
            continue
        target = targets.setdefault(
            event.user, TargetedUser(event.user, queue[0].time, event.time, set())
        )
        target.ips |= ips
        target.last = event.time
    return sorted(targets.values(), key=lambda t: len(t.ips), reverse=True)
