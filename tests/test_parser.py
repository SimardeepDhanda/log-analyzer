from datetime import datetime

from loganalyzer.parser import parse_line

NOW = datetime(2027, 1, 2)
FAILED = "web1 sshd[1]: Failed password for {} from 203.0.113.7 port 22 ssh2"


def test_failed_login():
    [event] = parse_line("Jan  1 03:00:00 " + FAILED.format("invalid user bob"), NOW)
    assert (event.ip, event.user, event.success) == ("203.0.113.7", "bob", False)
    assert event.time == datetime(2027, 1, 1, 3)


def test_december_line_read_in_january_is_last_year():
    [event] = parse_line("Dec 31 23:00:00 " + FAILED.format("root"), NOW)
    assert event.time.year == 2026


def test_leap_day():
    [event] = parse_line("Feb 29 10:00:00 " + FAILED.format("root"), NOW)
    assert event.time == datetime(2024, 2, 29, 10)


def test_iso_timestamp_and_accepted_key():
    line = "2026-12-28T03:12:01.5+00:00 web1 sshd-session[1]: Accepted publickey for sam from ::1 port 22 ssh2: RSA x"
    [event] = parse_line(line)
    assert event.success and event.ip == "::1"
    assert event.time.tzinfo is None


def test_repeated_message_counts_each_attempt():
    line = "Jan  1 03:00:00 web1 sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.7 port 22 ssh2]"
    assert len(parse_line(line, NOW)) == 3


def test_other_lines_are_ignored():
    assert parse_line("Jan  1 03:00:00 web1 CRON[1]: session opened", NOW) == []
    assert parse_line("", NOW) == []
