import pytest

from pfsense_mcp.analyzer import (
    analyze_traffic_logs,
    audit_firewall_rules,
    enrich_with_hostnames,
    parse_filterlog_entry,
)

SAMPLE_TCP_BLOCK = (
    "Dec 18 07:30:01 pfSense filterlog[12345]: "
    "5,,,1000000103,igb0,match,block,in,4,0x0,,54,12345,0,DF,6,tcp,60,"
    "203.0.113.50,198.51.100.10,54321,22,0,S,123456,,64240,,mss"
)

SAMPLE_UDP_PASS = (
    "Dec 18 07:30:02 pfSense filterlog[12345]: "
    "12,,,1000000201,igb1,match,pass,in,4,0x0,,64,54321,0,none,17,udp,76,"
    "192.168.1.50,1.1.1.1,51234,53,56"
)


def test_parse_filterlog_tcp_block():
    parsed = parse_filterlog_entry(SAMPLE_TCP_BLOCK)
    assert parsed is not None
    assert parsed["action"] == "block"
    assert parsed["direction"] == "in"
    assert parsed["interface"] == "igb0"
    assert parsed["protocol"] == "tcp"
    assert parsed["src_ip"] == "203.0.113.50"
    assert parsed["dst_ip"] == "198.51.100.10"
    assert parsed["dst_port"] == "22"


def test_parse_filterlog_dict_entry():
    entry = {
        "action": "block",
        "interface": "wan",
        "protocol": "tcp",
        "src": "45.33.32.156",
        "dst": "198.51.100.10",
        "dstport": "3389",
    }
    parsed = parse_filterlog_entry(entry)
    assert parsed is not None
    assert parsed["src_ip"] == "45.33.32.156"
    assert parsed["dst_port"] == "3389"


def test_analyze_traffic_logs_aggregates_counts():
    logs = [SAMPLE_TCP_BLOCK, SAMPLE_TCP_BLOCK, SAMPLE_UDP_PASS]
    summary = analyze_traffic_logs(logs)
    assert summary["total_entries"] == 3
    assert summary["parsed_entries"] == 3
    assert summary["actions"]["block"] == 2
    assert summary["actions"]["pass"] == 1
    assert summary["top_blocked_sources"][0] == {"ip": "203.0.113.50", "count": 2}
    assert summary["top_targeted_ports"][0] == {"port": "22", "protocol": "tcp", "count": 2}


def test_audit_firewall_rules_flags_risky_wan_pass_and_unlogged_block():
    rules = [
        {
            "id": 1,
            "interface": ["wan"],
            "type": "pass",
            "source": "any",
            "destination": "any",
            "descr": "",
            "log": False,
        },
        {
            "id": 2,
            "interface": ["wan"],
            "type": "block",
            "source": "any",
            "destination": "any",
            "descr": "Default deny",
            "log": False,
        },
        {
            "id": 3,
            "interface": ["lan"],
            "type": "pass",
            "source": "lan",
            "destination": "any",
            "descr": "LAN out",
            "disabled": True,
        },
    ]
    report = audit_firewall_rules(rules)
    assert report["total_rules"] == 3
    severities = [issue["severity"] for issue in report["issues"]]
    codes = [issue["code"] for issue in report["issues"]]
    assert "critical" in severities
    assert "WAN_ANY_ANY_PASS" in codes
    assert "UNLOGGED_WAN_BLOCK" in codes
    assert "DISABLED_RULE" in codes


def test_parse_filterlog_rest_text_wrapper_ipv6():
    entry = {
        "id": 0,
        "text": (
            "Dec 18 07:56:53 pfSense filterlog[74120]: "
            "6,,,1000000105,vtnet1.100,match,block,in,6,0x00,0x10fc4,255,UDP,17,108,"
            "fe80::7a28:caff:fe80:2a3a,ff02::fb,5353,5353,108"
        ),
    }
    parsed = parse_filterlog_entry(entry)
    assert parsed is not None
    assert parsed["action"] == "block"
    assert parsed["interface"] == "vtnet1.100"
    assert parsed["protocol"] == "udp"
    assert parsed["src_ip"] == "fe80::7a28:caff:fe80:2a3a"
    assert parsed["dst_ip"] == "ff02::fb"
    assert parsed["src_port"] == "5353"
    assert parsed["dst_port"] == "5353"


def _block_line(src: str, dst: str, port: int, ts: str = "Dec 18 07:30:01") -> str:
    return (
        f"{ts} pfSense filterlog[1]: 5,,,1000000103,igb0,match,block,in,4,0x0,,54,1,0,DF,6,tcp,60,"
        f"{src},{dst},40000,{port},0,S,1,,64240,,mss"
    )


def test_analyze_detects_port_scan_and_host_sweep():
    lines = [_block_line("203.0.113.9", "198.51.100.10", port) for port in range(20, 35)]
    lines += [_block_line("203.0.113.77", f"198.51.100.{i}", 22) for i in range(1, 13)]
    report = analyze_traffic_logs(lines, port_scan_threshold=10, host_sweep_threshold=10)
    types = {(f["type"], f["ip"]) for f in report["findings"]}
    assert ("port_scan", "203.0.113.9") in types
    assert ("host_sweep", "203.0.113.77") in types
    assert ("high_block_volume", "203.0.113.9") in types
    assert ("port_scan", "203.0.113.77") not in types


def test_analyze_thresholds_are_configurable():
    lines = [_block_line("203.0.113.9", "198.51.100.10", port) for port in range(20, 25)]
    assert not analyze_traffic_logs(lines)["findings"]
    report = analyze_traffic_logs(lines, block_threshold=100, port_scan_threshold=5)
    assert [f["type"] for f in report["findings"]] == ["port_scan"]


def test_analyze_reports_time_window_for_both_timestamp_formats():
    lines = [
        _block_line("203.0.113.9", "198.51.100.10", 22, ts="Dec 18 07:30:01"),
        _block_line("203.0.113.9", "198.51.100.10", 22, ts="Dec 18 09:15:00"),
    ]
    window = analyze_traffic_logs(lines)["time_window"]
    assert window["first_seen"].endswith("12-18T07:30:01")
    assert window["last_seen"].endswith("12-18T09:15:00")

    rfc5424 = (
        "<134>1 2024-12-18T07:30:01.123456+01:00 pfSense filterlog 1 - - "
        "5,,,1000000103,igb0,match,block,in,4,0x0,,54,1,0,DF,6,tcp,60,"
        "203.0.113.9,198.51.100.10,40000,22,0,S,1,,64240,,mss"
    )
    parsed = parse_filterlog_entry(rfc5424)
    assert parsed["timestamp"] == "2024-12-18T07:30:01.123456+01:00"
    assert parsed["src_ip"] == "203.0.113.9"


def test_enrich_with_hostnames():
    report = analyze_traffic_logs([_block_line("192.168.1.50", "1.1.1.1", 22)] * 10)
    enrich_with_hostnames(report, [{"ip": "192.168.1.50", "hostname": "laptop", "mac": "aa:bb"}])
    assert report["top_blocked_sources"][0]["hostname"] == "laptop"
    assert report["findings"][0]["hostname"] == "laptop"


def _codes(report):
    return [issue["code"] for issue in report["issues"]]


def test_audit_flags_exposed_service_and_any_protocol():
    rules = [
        {
            "id": 0,
            "interface": ["wan"],
            "type": "pass",
            "protocol": "tcp",
            "source": "any",
            "destination": "192.168.1.10",
            "destination_port": "443",
            "descr": "Web",
            "log": True,
        },
        {
            "id": 1,
            "interface": ["wan"],
            "type": "pass",
            "protocol": None,
            "source": "203.0.113.5",
            "destination": "192.168.1.11",
            "descr": "Partner",
            "log": True,
        },
    ]
    report = audit_firewall_rules(rules)
    assert _codes(report) == ["WAN_EXPOSED_SERVICE", "WAN_PASS_ANY_PROTOCOL"]
    assert report["severity_counts"] == {"medium": 2}


def test_audit_flags_unreachable_rules_after_catch_all():
    rules = [
        {
            "id": 0,
            "interface": ["lan"],
            "type": "pass",
            "ipprotocol": "inet46",
            "protocol": None,
            "source": "any",
            "destination": "any",
            "descr": "Allow all",
        },
        {
            "id": 1,
            "interface": ["lan"],
            "type": "block",
            "protocol": "tcp",
            "source": "any",
            "destination": "10.0.0.1",
            "descr": "Never hit",
        },
        {
            "id": 2,
            "interface": ["opt1"],
            "type": "block",
            "protocol": "tcp",
            "source": "any",
            "destination": "10.0.0.1",
            "descr": "Other interface",
        },
    ]
    report = audit_firewall_rules(rules)
    unreachable = [i for i in report["issues"] if i["code"] == "UNREACHABLE_RULE"]
    assert [i["rule_id"] for i in unreachable] == [1]


def test_audit_ipv4_catch_all_does_not_shadow_ipv6_rule():
    rules = [
        {
            "id": 0,
            "interface": ["lan"],
            "type": "pass",
            "ipprotocol": "inet",
            "protocol": None,
            "source": "any",
            "destination": "any",
            "descr": "v4",
        },
        {
            "id": 1,
            "interface": ["lan"],
            "type": "pass",
            "ipprotocol": "inet6",
            "protocol": None,
            "source": "any",
            "destination": "any",
            "descr": "v6",
        },
    ]
    assert "UNREACHABLE_RULE" not in _codes(audit_firewall_rules(rules))


def test_audit_flags_unknown_alias_only_when_aliases_given():
    rules = [
        {
            "id": 0,
            "interface": ["lan"],
            "type": "block",
            "protocol": "tcp",
            "source": "Bad_Hosts",
            "destination": "lan:ip",
            "destination_port": "Web_Ports",
            "descr": "x",
        },
        {
            "id": 1,
            "interface": ["opt2"],
            "type": "pass",
            "protocol": "tcp",
            "source": "opt2",
            "destination": "Known",
            "descr": "y",
        },
    ]
    assert "UNKNOWN_ALIAS" not in _codes(audit_firewall_rules(rules))
    report = audit_firewall_rules(rules, aliases=[{"name": "Known"}, {"name": "Web_Ports"}])
    unknown = [i for i in report["issues"] if i["code"] == "UNKNOWN_ALIAS"]
    assert len(unknown) == 1
    assert "Bad_Hosts" in unknown[0]["message"]


def test_audit_uses_configured_wan_interfaces_and_string_interface():
    rules = [
        {
            "id": 0,
            "interface": "opt1",
            "type": "pass",
            "protocol": "tcp",
            "source": "any",
            "destination": "any",
            "descr": "x",
        }
    ]
    assert "WAN_ANY_ANY_PASS" not in _codes(audit_firewall_rules(rules))
    assert "WAN_ANY_ANY_PASS" in _codes(audit_firewall_rules(rules, wan_interfaces={"wan", "opt1"}))


@pytest.mark.parametrize("restriction", [{"sched": "BusinessHours"}, {"tagged": "VPN"}, {"source_port": "53"}])
def test_audit_restricted_catch_all_does_not_make_later_rules_unreachable(restriction):
    rules = [
        {
            "id": 0,
            "interface": ["lan"],
            "type": "block",
            "ipprotocol": "inet46",
            "protocol": None,
            "source": "any",
            "destination": "any",
            "descr": "Restricted",
            **restriction,
        },
        {
            "id": 1,
            "interface": ["lan"],
            "type": "pass",
            "protocol": "tcp",
            "source": "any",
            "destination": "10.0.0.1",
            "descr": "Still reachable",
        },
    ]
    assert "UNREACHABLE_RULE" not in _codes(audit_firewall_rules(rules))
