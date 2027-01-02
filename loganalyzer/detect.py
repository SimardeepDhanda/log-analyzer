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


@dataclass
class Sprayer:
    ip: str
    first: datetime
    last: datetime
    users: set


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
    groups = _failures_with_many(events, "user", "ip", min_ips, window)
    return [TargetedUser(*group) for group in groups]


def find_spraying(events, min_users=5, window=timedelta(days=1)):
    """Flag ips with failed logins for at least `min_users` users inside `window`.

    The long window catches ips that try a few passwords on lots of accounts
    slowly enough to stay under the brute force threshold.
    """
    groups = _failures_with_many(events, "ip", "user", min_users, window)
    return [Sprayer(*group) for group in groups]


def _failures_with_many(events, key, other, minimum, window):
    """Group failures by `key`, keeping those with `minimum` different `other`s in `window`.

    Returns (key, first, last, others) tuples, most others first.
    """
    recent = defaultdict(deque)
    found = {}
    for event in sorted(events, key=lambda e: e.time):
        if event.success:
            continue
        name = getattr(event, key)
        queue = recent[name]
        queue.append(event)
        while event.time - queue[0].time > window:
            queue.popleft()
        others = {getattr(e, other) for e in queue}
        if len(others) < minimum:
            continue
        first, _, seen = found.get(name, (queue[0].time, None, set()))
        found[name] = (first, event.time, seen | others)
    groups = [(name, *group) for name, group in found.items()]
    return sorted(groups, key=lambda g: len(g[3]), reverse=True)
