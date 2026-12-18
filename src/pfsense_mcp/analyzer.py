"""Traffic log parser, aggregator, and firewall rule auditor for pfSense."""

from __future__ import annotations

from collections import Counter
import re
from typing import Any


_FILTERLOG_PREFIX_RE = re.compile(r"filterlog\[\d+\]:\s*(.+)$")


def parse_filterlog_entry(entry: str | dict[str, Any]) -> dict[str, Any] | None:
    """Parse a raw pfSense filterlog line or REST API log dict into a normalized dict."""
    if isinstance(entry, dict):
        if isinstance(entry.get("text"), str) and not (entry.get("action") or entry.get("src") or entry.get("src_ip")):
            return parse_filterlog_entry(entry["text"])
        src_ip = entry.get("src") or entry.get("src_ip") or entry.get("source")
        dst_ip = entry.get("dst") or entry.get("dst_ip") or entry.get("destination")
        if not (entry.get("action") or src_ip or dst_ip):
            return None
        return {
            "action": str(entry.get("action", "unknown")).lower(),
            "direction": str(entry.get("dir") or entry.get("direction") or "unknown").lower(),
            "interface": str(entry.get("interface", "unknown")).lower(),
            "protocol": str(entry.get("protocol") or entry.get("proto") or "unknown").lower(),
            "src_ip": str(src_ip or ""),
            "dst_ip": str(dst_ip or ""),
            "src_port": str(entry.get("srcport") or entry.get("src_port") or ""),
            "dst_port": str(entry.get("dstport") or entry.get("dst_port") or ""),
        }

    if not isinstance(entry, str) or not entry.strip():
        return None

    match = _FILTERLOG_PREFIX_RE.search(entry)
    csv_part = match.group(1) if match else entry.strip()
    fields = csv_part.split(",")
    if len(fields) < 18:
        return None

    interface = fields[4].lower()
    action = fields[6].lower()
    direction = fields[7].lower()
    ip_version = fields[8]

    if ip_version == "4" and len(fields) >= 20:
        protocol = fields[16].lower()
        src_ip = fields[18]
        dst_ip = fields[19]
        src_port = fields[20] if len(fields) > 20 and protocol in {"tcp", "udp"} else ""
        dst_port = fields[21] if len(fields) > 21 and protocol in {"tcp", "udp"} else ""
    elif ip_version == "6" and len(fields) >= 17:
        protocol = fields[12].lower()
        src_ip = fields[15]
        dst_ip = fields[16]
        src_port = fields[17] if len(fields) > 17 and protocol in {"tcp", "udp"} else ""
        dst_port = fields[18] if len(fields) > 18 and protocol in {"tcp", "udp"} else ""
    else:
        return None

    return {
        "action": action,
        "direction": direction,
        "interface": interface,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }


def analyze_traffic_logs(
    entries: list[str | dict[str, Any]],
    top_n: int = 10,
) -> dict[str, Any]:
    """Aggregate parsed pfSense filter logs into traffic statistics and findings."""
    actions: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    interfaces: Counter[str] = Counter()
    blocked_sources: Counter[str] = Counter()
    targeted_ports: Counter[tuple[str, str]] = Counter()
    parsed_count = 0

    for entry in entries:
        parsed = parse_filterlog_entry(entry)
        if not parsed:
            continue
        parsed_count += 1
        actions[parsed["action"]] += 1
        if parsed["protocol"]:
            protocols[parsed["protocol"]] += 1
        if parsed["interface"]:
            interfaces[parsed["interface"]] += 1
        if parsed["action"] in {"block", "reject"}:
            if parsed["src_ip"]:
                blocked_sources[parsed["src_ip"]] += 1
            if parsed["dst_port"]:
                targeted_ports[(parsed["dst_port"], parsed["protocol"])] += 1

    findings: list[str] = []
    if blocked_sources:
        top_ip, top_hits = blocked_sources.most_common(1)[0]
        if top_hits >= 10:
            findings.append(
                f"High block volume from {top_ip} ({top_hits} blocked packets) — possible scan or brute-force."
            )

    return {
        "total_entries": len(entries),
        "parsed_entries": parsed_count,
        "actions": dict(actions),
        "protocols": dict(protocols),
        "interfaces": dict(interfaces),
        "top_blocked_sources": [
            {"ip": ip, "count": count} for ip, count in blocked_sources.most_common(top_n)
        ],
        "top_targeted_ports": [
            {"port": port, "protocol": proto, "count": count}
            for (port, proto), count in targeted_ports.most_common(top_n)
        ],
        "findings": findings,
    }


def _is_any(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"any", "*"}
    if isinstance(value, dict):
        return bool(value.get("any")) or str(value.get("network", "")).lower() == "any"
    return False


def audit_firewall_rules(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit pfSense firewall rules for common security and hygiene issues."""
    issues: list[dict[str, Any]] = []

    for rule in rules:
        rule_id = rule.get("id")
        ifaces = [str(i).lower() for i in (rule.get("interface") or [])]
        rule_type = str(rule.get("type", "")).lower()
        descr = str(rule.get("descr") or "").strip()
        is_disabled = bool(rule.get("disabled"))
        is_logged = bool(rule.get("log"))

        if is_disabled:
            issues.append(
                {
                    "rule_id": rule_id,
                    "severity": "info",
                    "code": "DISABLED_RULE",
                    "message": f"Rule {rule_id} ({descr or 'no description'}) is disabled.",
                }
            )
            continue

        if rule_type == "pass" and "wan" in ifaces and _is_any(rule.get("source")) and _is_any(rule.get("destination")):
            issues.append(
                {
                    "rule_id": rule_id,
                    "severity": "critical",
                    "code": "WAN_ANY_ANY_PASS",
                    "message": f"Rule {rule_id} allows ANY source to ANY destination on WAN.",
                }
            )

        if rule_type in {"block", "reject"} and "wan" in ifaces and not is_logged:
            issues.append(
                {
                    "rule_id": rule_id,
                    "severity": "low",
                    "code": "UNLOGGED_WAN_BLOCK",
                    "message": f"Block rule {rule_id} ({descr or 'no description'}) on WAN has logging disabled.",
                }
            )

        if not descr:
            issues.append(
                {
                    "rule_id": rule_id,
                    "severity": "low",
                    "code": "MISSING_DESCRIPTION",
                    "message": f"Rule {rule_id} has no description.",
                }
            )

    return {
        "total_rules": len(rules),
        "issue_count": len(issues),
        "issues": issues,
    }
