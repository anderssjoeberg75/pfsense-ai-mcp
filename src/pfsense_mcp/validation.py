"""Strict input validation for values that are sent to pfSense (rules, interfaces, IPs)."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal, get_args

RuleType = Literal["pass", "block", "reject"]
IpProtocol = Literal["inet", "inet6", "inet46"]
Protocol = Literal["any", "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "igmp", "pim", "ospf", "carp"]

PORT_PROTOCOLS = {"tcp", "udp", "tcp/udp"}

_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.]{1,32}$")
# Alias names and interface networks such as "lan", "opt1", "lan:ip", "MyAlias_1".
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}(:ip)?$")
_ALIAS_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_DESCRIPTION_LENGTH = 255


class ValidationError(ValueError):
    """Raised when user-supplied input is not acceptable for pfSense."""


def _choice(value: str, allowed: tuple[str, ...], field: str) -> str:
    normalized = value.strip().lower()
    if normalized not in allowed:
        raise ValidationError(f"Invalid {field} '{value}'. Allowed: {', '.join(allowed)}.")
    return normalized


def validate_rule_type(value: str) -> str:
    return _choice(value, get_args(RuleType), "rule_type")


def validate_ip_protocol(value: str) -> str:
    return _choice(value, get_args(IpProtocol), "ip_protocol")


def validate_protocol(value: str) -> str:
    return _choice(value, get_args(Protocol), "protocol")


def validate_interface(value: str) -> str:
    normalized = value.strip().lower()
    if not _INTERFACE_RE.fullmatch(normalized):
        raise ValidationError(
            f"Invalid interface '{value}'. Use a pfSense interface id such as 'wan', 'lan' or 'opt1'."
        )
    return normalized


def validate_address(value: str, field: str = "address") -> str:
    """Validate a rule source/destination: any, (self), IP/CIDR, alias or interface network.

    A leading '!' (negation) is allowed.
    """
    raw = value.strip()
    if not raw:
        raise ValidationError(f"{field} must not be empty (use 'any').")
    negated = raw.startswith("!")
    body = raw[1:] if negated else raw
    prefix = "!" if negated else ""

    if body.lower() in {"any", "(self)"}:
        if negated and body.lower() == "any":
            raise ValidationError(f"{field} '!any' matches nothing.")
        return prefix + body.lower()
    try:
        network = ipaddress.ip_network(body, strict=False)
        return prefix + (str(network.network_address) if "/" not in body else str(network))
    except ValueError:
        pass
    if _NAME_RE.fullmatch(body):
        return prefix + body
    raise ValidationError(
        f"Invalid {field} '{value}'. Use 'any', '(self)', an IP address/CIDR, an alias name "
        "or an interface network such as 'lan' or 'wan:ip' (optionally prefixed with '!')."
    )


def validate_port(value: str, field: str = "port") -> str:
    """Validate a port, a port range ('1000:2000' or '1000-2000') or a port alias."""
    raw = value.strip()
    if not raw:
        return ""
    if _ALIAS_RE.fullmatch(raw):
        return raw
    parts = re.split(r"[:\-]", raw)
    if len(parts) > 2 or not all(p.isdigit() for p in parts):
        raise ValidationError(f"Invalid {field} '{value}'. Use 22, 1000:2000 or a port alias.")
    numbers = [int(p) for p in parts]
    if not all(1 <= n <= 65535 for n in numbers):
        raise ValidationError(f"Invalid {field} '{value}': ports must be between 1 and 65535.")
    if len(numbers) == 2 and numbers[0] > numbers[1]:
        raise ValidationError(f"Invalid {field} '{value}': range start is greater than end.")
    return ":".join(str(n) for n in numbers)


def validate_description(value: str) -> str:
    cleaned = value.strip()
    if _CONTROL_CHARS_RE.search(cleaned):
        raise ValidationError("descr must not contain control characters or line breaks.")
    if len(cleaned) > MAX_DESCRIPTION_LENGTH:
        raise ValidationError(f"descr must be at most {MAX_DESCRIPTION_LENGTH} characters.")
    return cleaned


def validate_ip(value: str) -> str:
    """Validate a single IP address (used for filtering connection states)."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address '{value}'.") from exc


def validate_rule_id(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError("rule_id must be a non-negative integer.")
    return value
