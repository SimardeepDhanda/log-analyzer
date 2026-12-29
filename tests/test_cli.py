import pytest

from loganalyzer.cli import is_ignored, main, network


def test_ignored_range_is_skipped(capsys):
    assert main(["samples/auth.log", "--ignore", "203.0.113.0/24"]) == 0
    assert "2 login attempts, 0 suspicious ips" in capsys.readouterr().out


def test_is_ignored():
    networks = [network("10.0.0.5"), network("2001:db8::/32")]
    assert is_ignored("10.0.0.5", networks)
    assert is_ignored("2001:db8::1", networks)
    assert not is_ignored("10.0.0.6", networks)
    assert not is_ignored("some.host.example", networks)


def test_bad_ignore_value(capsys):
    with pytest.raises(SystemExit):
        main(["samples/auth.log", "--ignore", "nope"])
    assert "nope" in capsys.readouterr().err
