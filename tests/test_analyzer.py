from pfsense_mcp.analyzer import (
    parse_filterlog_entry,
    analyze_traffic_logs,
    audit_firewall_rules,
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
