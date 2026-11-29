"""Input checking for the scanner.

Everything here is pure checking (no network needed), so it is fast and easy
to test. The error messages are written for the person using the window,
so the GUI can show them as they are.
"""
from __future__ import annotations

import ipaddress
import re
import socket

MIN_PORT = 1
MAX_PORT = 65535


class ValidationError(ValueError):
    """Raised when something the user typed is not acceptable.

    str(error) is a friendly message that can be shown directly.
    """


# A hostname is dot-separated parts of letters, digits and hyphens,
# where no part starts or ends with a hyphen (e.g. scanme.nmap.org).
_HOST_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def validate_target(text: str) -> str:
    """Check the target and return it cleaned up (no spaces around it).

    Accepts an IPv4 address, an IPv6 address, or a hostname.
    """
    target = (text or "").strip()

    if not target:
        raise ValidationError("Please enter a target (an IP address or a website name).")

    if "://" in target or "/" in target:
        raise ValidationError(
            "Enter just the address, for example 192.168.1.10 or scanme.nmap.org "
            "(no http:// and no slashes). Scanning a whole network is not supported yet."
        )

    if " " in target:
        raise ValidationError("The target cannot contain spaces.")

    # IP address (IPv4 or IPv6)
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    # Looks like an IPv4 address but is not valid, e.g. 999.1.1.1 or 192.168.1
    if re.fullmatch(r"[0-9.]+", target):
        raise ValidationError(
            f"'{target}' is not a valid IP address. "
            "An IP address has four numbers from 0 to 255, like 192.168.1.10."
        )

    # Hostname
    if len(target) > 253 or not all(_HOST_LABEL.match(p) for p in target.rstrip(".").split(".")):
        raise ValidationError(
            f"'{target}' is not a valid IP address or website name."
        )

    return target


def _to_port_number(value, label: str) -> int:
    """Turn what the user typed (text or number) into a port number."""
    if isinstance(value, bool):
        raise ValidationError(f"The {label} port must be a whole number.")
    if isinstance(value, int):
        number = value
    else:
        text = str(value).strip()
        if not text:
            raise ValidationError(f"Please enter the {label} port.")
        if not re.fullmatch(r"[0-9]+", text):
            raise ValidationError(f"The {label} port must be a whole number, not '{text}'.")
        number = int(text)

    if not MIN_PORT <= number <= MAX_PORT:
        raise ValidationError(
            f"The {label} port must be between {MIN_PORT} and {MAX_PORT} (you entered {number})."
        )
    return number


def validate_port_range(start, end) -> tuple[int, int]:
    """Check the port range and return it as (start, end) numbers."""
    start_port = _to_port_number(start, "start")
    end_port = _to_port_number(end, "end")

    if start_port > end_port:
        raise ValidationError(
            f"The start port ({start_port}) cannot be bigger than the end port ({end_port})."
        )
    return start_port, end_port


def resolve_target(target: str) -> str:
    """Turn a hostname into an IP address (this one does use the network).

    IP addresses are returned unchanged. Raises ValidationError if the
    name cannot be found.
    """
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValidationError(
            f"Could not find '{target}'. Check the spelling and your internet connection."
        ) from None


def is_private_address(ip: str) -> bool:
    """True for addresses inside your own network or your own computer.

    The GUI uses this to decide whether to ask 'do you have permission to
    scan this?' (needed for anything that is NOT private).
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local