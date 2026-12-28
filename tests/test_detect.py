from datetime import datetime, timedelta

from loganalyzer.cli import main
from loganalyzer.detect import find_brute_force
from loganalyzer.parser import Event

START = datetime(2026, 12, 1)


def fails(count, gap, ip="203.0.113.7"):
    return [Event(START + i * gap, ip, "root", False) for i in range(count)]


def test_fast_failures_are_flagged():
    [alert] = find_brute_force(fails(6, timedelta(seconds=5)))
    assert alert.failures == 6
    assert alert.first == START
    assert alert.last == START + timedelta(seconds=25)


def test_slow_failures_are_not():
    assert find_brute_force(fails(20, timedelta(minutes=5))) == []


def test_login_after_brute_force_is_recorded():
    events = fails(5, timedelta(seconds=5))
    events.append(Event(START + timedelta(minutes=1), "203.0.113.7", "root", True))
    events.append(Event(START + timedelta(minutes=1), "198.51.100.1", "sam", True))
    [alert] = find_brute_force(events)
    assert alert.logged_in_as == {"root"}


def test_cli_on_sample(capsys):
    assert main(["samples/auth.log"]) == 0
    out = capsys.readouterr().out
    assert "9 login attempts, 1 suspicious ips" in out
    assert "then logged in as deploy" in out


def test_missing_file(capsys):
    assert main(["nope.log"]) == 2
    assert "can't read nope.log" in capsys.readouterr().err
