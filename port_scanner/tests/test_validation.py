import pytest

from core.validation import (ValidationError, is_private_address,
                             resolve_target, validate_port_range,
                             validate_target)


# ---------- target ----------
def test_valid_targets_are_accepted():
    for good in ["192.168.1.10", "127.0.0.1", "::1", "scanme.nmap.org",
                 "localhost", "my-server.example.com", "example.com."]:
        assert validate_target(good) == good


def test_spaces_around_target_are_removed():
    assert validate_target("  192.168.1.10  ") == "192.168.1.10"


def test_bad_targets_are_rejected():
    bad = ["", "   ", None, "999.1.1.1", "192.168.1", "http://example.com",
           "192.168.1.0/24", "bad host", "-bad.com", "bad-.com",
           "exa_mple.com", "a..b.com", "x" * 300]
    for value in bad:
        with pytest.raises(ValidationError):
            validate_target(value)


# ---------- port range ----------
def test_valid_ranges_are_accepted():
    assert validate_port_range(1, 1024) == (1, 1024)
    assert validate_port_range("20", "25") == (20, 25)      # text from the window
    assert validate_port_range(" 80 ", " 80 ") == (80, 80)  # single port
    assert validate_port_range(1, 65535) == (1, 65535)


def test_bad_ranges_are_rejected():
    bad = [(0, 100), (1, 65536), (-5, 10), (100, 50),
           ("", "80"), ("80", ""), ("abc", "80"), ("1.5", "80"),
           ("80", "http"), (None, 80), (True, 80)]
    for start, end in bad:
        with pytest.raises(ValidationError):
            validate_port_range(start, end)


def test_range_message_mentions_the_problem():
    with pytest.raises(ValidationError) as err:
        validate_port_range(500, 100)
    assert "500" in str(err.value) and "100" in str(err.value)


# ---------- resolving / private addresses ----------
def test_resolve_returns_ip_unchanged():
    assert resolve_target("10.0.0.5") == "10.0.0.5"


def test_resolve_unknown_name_gives_friendly_error():
    with pytest.raises(ValidationError):
        resolve_target("this-name-should-not-exist.invalid")


def test_private_address_detection():
    for ip in ["127.0.0.1", "192.168.1.10", "10.0.0.5", "172.16.0.1", "::1"]:
        assert is_private_address(ip)
    for ip in ["8.8.8.8", "45.33.32.156"]:
        assert not is_private_address(ip)
    assert not is_private_address("not-an-ip")