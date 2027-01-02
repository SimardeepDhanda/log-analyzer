from datetime import datetime, timedelta

from loganalyzer.cli import main
from loganalyzer.detect import find_brute_force, find_spraying, find_targeted_users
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


def spread(count, gap):
    return [Event(START + i * gap, f"203.0.113.{i}", "root", False) for i in range(count)]


def test_one_user_hit_from_many_ips():
    events = spread(6, timedelta(minutes=5))
    assert find_brute_force(events) == []
    [target] = find_targeted_users(events)
    assert target.user == "root"
    assert len(target.ips) == 6
    assert target.first == START
    assert target.last == START + timedelta(minutes=25)


def test_many_ips_spread_over_days_are_not_flagged():
    assert find_targeted_users(spread(10, timedelta(hours=6))) == []


def test_many_failures_from_one_ip_is_not_a_targeted_user():
    assert find_targeted_users(fails(20, timedelta(seconds=5))) == []


def test_cli_shows_targeted_user(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("".join(
        f"Dec  1 03:0{i}:00 web1 sshd[1]: Failed password for root from 203.0.113.{i} port 22 ssh2\n"
        for i in range(5)
    ))
    assert main([str(log)]) == 0
    assert "user root\n  failed logins from 5 ips" in capsys.readouterr().out


def spray(count, gap):
    return [Event(START + i * gap, "203.0.113.7", f"user{i}", False) for i in range(count)]


def test_slow_spraying_is_flagged():
    events = spray(8, timedelta(hours=1))
    assert find_brute_force(events) == []
    [sprayer] = find_spraying(events)
    assert sprayer.ip == "203.0.113.7"
    assert len(sprayer.users) == 8
    assert sprayer.first == START
    assert sprayer.last == START + timedelta(hours=7)


def test_same_user_over_and_over_is_not_spraying():
    assert find_spraying(fails(20, timedelta(hours=1))) == []


def write_spray(path, minutes):
    path.write_text("".join(
        f"Dec  1 0{i * minutes // 60}:{i * minutes % 60:02}:00 web1 sshd[1]: "
        f"Failed password for user{i} from 203.0.113.7 port 22 ssh2\n"
        for i in range(5)
    ))


def test_cli_shows_sprayer(tmp_path, capsys):
    write_spray(tmp_path / "auth.log", minutes=30)
    assert main([str(tmp_path / "auth.log")]) == 0
    out = capsys.readouterr().out
    assert "1 suspicious ips" in out
    assert "slowly tried 5 users" in out


def test_cli_does_not_list_brute_force_ip_twice(tmp_path, capsys):
    write_spray(tmp_path / "auth.log", minutes=1)
    assert main([str(tmp_path / "auth.log")]) == 0
    out = capsys.readouterr().out
    assert "1 suspicious ips" in out
    assert "slowly tried" not in out
