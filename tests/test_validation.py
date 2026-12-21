import pytest

from pfsense_mcp.validation import (
    ValidationError,
    validate_address,
    validate_description,
    validate_interface,
    validate_ip,
    validate_port,
    validate_protocol,
    validate_rule_id,
    validate_rule_type,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("any", "any"),
        ("ANY", "any"),
        ("(self)", "(self)"),
        ("203.0.113.50", "203.0.113.50"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("2001:db8::/32", "2001:db8::/32"),
        ("!192.168.1.0/24", "!192.168.1.0/24"),
        ("lan", "lan"),
        ("wan:ip", "wan:ip"),
        ("Blocked_Hosts", "Blocked_Hosts"),
    ],
)
def test_validate_address_accepts(value, expected):
    assert validate_address(value) == expected


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0/0; reboot", "1.2.3.4 && rm -rf /", "$(id)", "", "!any", "a" * 40, "lan;ip", "10.0.0.1/99"],
)
def test_validate_address_rejects_injection_and_garbage(value):
    with pytest.raises(ValidationError):
        validate_address(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("22", "22"), ("1000:2000", "1000:2000"), ("1000-2000", "1000:2000"), ("", ""), ("Web_Ports", "Web_Ports")],
)
def test_validate_port_accepts(value, expected):
    assert validate_port(value) == expected


@pytest.mark.parametrize("value", ["0", "70000", "2000:1000", "22;reboot", "1:2:3"])
def test_validate_port_rejects(value):
    with pytest.raises(ValidationError):
        validate_port(value)


def test_validate_choices():
    assert validate_rule_type("PASS") == "pass"
    assert validate_protocol("tcp/udp") == "tcp/udp"
    with pytest.raises(ValidationError):
        validate_rule_type("allow")
    with pytest.raises(ValidationError):
        validate_protocol("tcp; reboot")


def test_validate_interface():
    assert validate_interface("WAN") == "wan"
    assert validate_interface("opt1") == "opt1"
    with pytest.raises(ValidationError):
        validate_interface("wan; reboot")


def test_validate_description():
    assert validate_description("  Block SSH scanner ") == "Block SSH scanner"
    with pytest.raises(ValidationError):
        validate_description("line1\nline2")
    with pytest.raises(ValidationError):
        validate_description("x" * 300)


def test_validate_ip_and_rule_id():
    assert validate_ip("192.168.1.10") == "192.168.1.10"
    with pytest.raises(ValidationError):
        validate_ip("192.168.1")
    assert validate_rule_id(0) == 0
    for bad in (-1, True, "3"):
        with pytest.raises(ValidationError):
            validate_rule_id(bad)
