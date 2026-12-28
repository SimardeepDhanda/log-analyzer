import argparse
import sys
from datetime import timedelta

from .detect import find_brute_force
from .parser import parse_line


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="loganalyzer", description="Flag brute-force ssh logins in an auth log."
    )
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=positive_int, default=5,
                        help="failed logins needed to flag an ip (default: 5)")
    parser.add_argument("--window", type=positive_int, default=10,
                        help="minutes the failures must fall within (default: 10)")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = [event for line in f for event in parse_line(line)]
    except OSError as e:
        print(f"can't read {args.logfile}: {e.strerror}", file=sys.stderr)
        return 2

    alerts = find_brute_force(events, args.threshold, timedelta(minutes=args.window))
    print(f"{len(events)} login attempts, {len(alerts)} suspicious ips")
    for alert in alerts:
        print(f"\n{alert.ip}")
        print(f"  {alert.failures} failed logins, {alert.first} to {alert.last}")
        print(f"  users tried: {', '.join(sorted(alert.users))}")
        if alert.logged_in_as:
            print(f"  WARNING: then logged in as {', '.join(sorted(alert.logged_in_as))}")
    return 0
