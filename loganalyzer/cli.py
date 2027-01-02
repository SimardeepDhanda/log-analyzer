import argparse
import ipaddress
import sys
from datetime import timedelta

from .detect import find_brute_force, find_spraying, find_targeted_users
from .parser import parse_line


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def network(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def is_ignored(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False  # sshd can log a hostname instead of an ip
    return any(address in net for net in networks)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="loganalyzer", description="Flag brute-force ssh logins in an auth log."
    )
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=positive_int, default=5,
                        help="failed logins needed to flag an ip (default: 5)")
    parser.add_argument("--window", type=positive_int, default=10,
                        help="minutes the failures must fall within (default: 10)")
    parser.add_argument("--min-ips", type=positive_int, default=5,
                        help="ips failing on one user within an hour to flag it (default: 5)")
    parser.add_argument("--min-users", type=positive_int, default=5,
                        help="users one ip fails on within a day to flag it (default: 5)")
    parser.add_argument("--ignore", type=network, action="append", default=[], metavar="IP",
                        help="skip an ip or range like 10.0.0.0/8, can be repeated")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = [event for line in f for event in parse_line(line)]
    except OSError as e:
        print(f"can't read {args.logfile}: {e.strerror}", file=sys.stderr)
        return 2
    events = [e for e in events if not is_ignored(e.ip, args.ignore)]

    window = timedelta(minutes=args.window)
    alerts = find_brute_force(events, args.threshold, window)
    flagged = {alert.ip for alert in alerts}
    sprayers = [s for s in find_spraying(events, args.min_users) if s.ip not in flagged]
    print(f"{len(events)} login attempts, {len(alerts) + len(sprayers)} suspicious ips")
    for alert in alerts:
        print(f"\n{alert.ip}")
        print(f"  {alert.failures} failed logins, {alert.first} to {alert.last}")
        print(f"  users tried: {', '.join(sorted(alert.users))}")
        if alert.logged_in_as:
            print(f"  WARNING: then logged in as {', '.join(sorted(alert.logged_in_as))}")

    for sprayer in sprayers:
        print(f"\n{sprayer.ip}")
        print(f"  slowly tried {len(sprayer.users)} users, {sprayer.first} to {sprayer.last}")
        print(f"  users tried: {', '.join(sorted(sprayer.users))}")

    for target in find_targeted_users(events, args.min_ips):
        print(f"\nuser {target.user}")
        print(f"  failed logins from {len(target.ips)} ips, {target.first} to {target.last}")
    return 0
