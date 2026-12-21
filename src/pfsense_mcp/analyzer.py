"""Traffic log parser, aggregator, and firewall rule auditor for pfSense."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

_FILTERLOG_PREFIX_RE = re.compile(r"filterlog\[\d+\]:\s*(.+)$")
# RFC 5424 style (pfSense 2.6+ default): "<134>1 2024-12-18T07:30:01.123456+01:00 host filterlog ..."
_ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)")
# BSD syslog style: "Dec 18 07:30:01"
_BSD_TS_RE = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

_ANY_PROTOCOL_VALUES = {"", "any", "none", "null"}
_IMPLICIT_NETWORK_NAMES = {"any", "(self)", "l2tp", "pppoe", "openvpn", "ipsec"}
_OPT_INTERFACE_RE = re.compile(r"^opt\d+$")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$")


def parse_log_timestamp(line: str) -> datetime | None:
    """Parse a syslog timestamp (RFC 5424 or BSD format) from a log line."""
    iso = _ISO_TS_RE.search(line)
    if iso:
        try:
            return datetime.fromisoformat(iso.group(1).replace("Z", "+00:00"))
        except ValueError:
            pass
    bsd = _BSD_TS_RE.search(line.strip())
    if bsd:
        # BSD syslog has no year: assume the current one, or last year for entries that
        # would otherwise lie in the future (e.g. December logs read in January).
        now = datetime.now()
        stamp = " ".join(bsd.group(1).split())
        try:
            parsed = datetime.strptime(f"{now.year} {stamp}", "%Y %b %d %H:%M:%S")
        except ValueError:
            try:
                parsed = datetime.strptime(f"{now.year - 1} {stamp}", "%Y %b %d %H:%M:%S")
            except ValueError:
                return None
        if parsed > now + timedelta(days=1):
            parsed = parsed.replace(year=parsed.year - 1)
        return parsed
    return None


def parse_filterlog_entry(entry: str | dict[str, Any]) -> dict[str, Any] | None:
    """Parse a raw pfSense filterlog line or REST API log dict into a normalized dict."""
    if isinstance(entry, dict):
        if isinstance(entry.get("text"), str) and not (entry.get("action") or entry.get("src") or entry.get("src_ip")):
            return parse_filterlog_entry(entry["text"])
        src_ip = entry.get("src") or entry.get("src_ip") or entry.get("source")
        dst_ip = entry.get("dst") or entry.get("dst_ip") or entry.get("destination")
        if not (entry.get("action") or src_ip or dst_ip):
            return None
        timestamp = entry.get("time") or entry.get("timestamp")
        parsed_ts = parse_log_timestamp(str(timestamp)) if timestamp else None
        return {
            "timestamp": parsed_ts.isoformat() if parsed_ts else None,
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

    timestamp = parse_log_timestamp(entry)
    return {
        "timestamp": timestamp.isoformat() if timestamp else None,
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
    *,
    block_threshold: int = 10,
    port_scan_threshold: int = 10,
    host_sweep_threshold: int = 10,
) -> dict[str, Any]:
    """Aggregate parsed pfSense filter logs into traffic statistics and findings.

    Findings cover high-volume blocked sources, port scans (one source hitting many distinct
    destination ports) and host sweeps (one source hitting many distinct destination hosts).
    """
    actions: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    interfaces: Counter[str] = Counter()
    blocked_sources: Counter[str] = Counter()
    targeted_ports: Counter[tuple[str, str]] = Counter()
    ports_per_source: defaultdict[str, set[str]] = defaultdict(set)
    hosts_per_source: defaultdict[str, set[str]] = defaultdict(set)
    timestamps: list[str] = []
    parsed_count = 0

    for entry in entries:
        parsed = parse_filterlog_entry(entry)
        if not parsed:
            continue
        parsed_count += 1
        if parsed.get("timestamp"):
            timestamps.append(parsed["timestamp"])
        actions[parsed["action"]] += 1
        if parsed["protocol"]:
            protocols[parsed["protocol"]] += 1
        if parsed["interface"]:
            interfaces[parsed["interface"]] += 1
        if parsed["action"] in {"block", "reject"}:
            src = parsed["src_ip"]
            if src:
                blocked_sources[src] += 1
                if parsed["dst_ip"]:
                    hosts_per_source[src].add(parsed["dst_ip"])
            if parsed["dst_port"]:
                targeted_ports[(parsed["dst_port"], parsed["protocol"])] += 1
                if src:
                    ports_per_source[src].add(parsed["dst_port"])

    findings: list[dict[str, Any]] = []
    for ip, hits in blocked_sources.most_common(top_n):
        if hits >= block_threshold:
            findings.append(
                {
                    "type": "high_block_volume",
                    "ip": ip,
                    "count": hits,
                    "message": f"High block volume from {ip} ({hits} blocked packets) — possible scan or brute-force.",
                }
            )
    for ip, ports in sorted(ports_per_source.items(), key=lambda kv: -len(kv[1])):
        if len(ports) >= port_scan_threshold:
            sample = sorted(ports, key=lambda p: int(p) if p.isdigit() else 0)[:20]
            findings.append(
                {
                    "type": "port_scan",
                    "ip": ip,
                    "distinct_ports": len(ports),
                    "sample_ports": sample,
                    "message": f"{ip} was blocked on {len(ports)} distinct destination ports — likely port scan.",
                }
            )
    for ip, hosts in sorted(hosts_per_source.items(), key=lambda kv: -len(kv[1])):
        if len(hosts) >= host_sweep_threshold:
            findings.append(
                {
                    "type": "host_sweep",
                    "ip": ip,
                    "distinct_hosts": len(hosts),
                    "message": f"{ip} was blocked towards {len(hosts)} distinct hosts — likely network sweep.",
                }
            )

    time_window = None
    if timestamps:
        ordered = sorted(timestamps)
        time_window = {"first_seen": ordered[0], "last_seen": ordered[-1]}

    return {
        "total_entries": len(entries),
        "parsed_entries": parsed_count,
        "time_window": time_window,
        "actions": dict(actions),
        "protocols": dict(protocols),
        "interfaces": dict(interfaces),
        "top_blocked_sources": [{"ip": ip, "count": count} for ip, count in blocked_sources.most_common(top_n)],
        "top_targeted_ports": [
            {"port": port, "protocol": proto, "count": count}
            for (port, proto), count in targeted_ports.most_common(top_n)
        ],
        "thresholds": {
            "block": block_threshold,
            "port_scan": port_scan_threshold,
            "host_sweep": host_sweep_threshold,
        },
        "findings": findings,
    }


def enrich_with_hostnames(analysis: dict[str, Any], leases: list[dict[str, Any]]) -> dict[str, Any]:
    """Add DHCP hostnames/MACs to IPs in an analysis result (in place) and return it."""
    by_ip: dict[str, dict[str, str]] = {}
    for lease in leases:
        ip = str(lease.get("ip") or lease.get("address") or "")
        if not ip:
            continue
        by_ip[ip] = {
            "hostname": str(lease.get("hostname") or lease.get("descr") or ""),
            "mac": str(lease.get("mac") or ""),
        }
    for item in analysis.get("top_blocked_sources", []):
        if item.get("ip") in by_ip:
            item.update(by_ip[item["ip"]])
    for finding in analysis.get("findings", []):
        if finding.get("ip") in by_ip:
            finding.update(by_ip[finding["ip"]])
    return analysis


# ---------------------------------------------------------------------------
# Rule audit
# ---------------------------------------------------------------------------


def _is_any(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() in {"any", "*"}
    if isinstance(value, dict):
        return bool(value.get("any")) or str(value.get("network", "")).lower() == "any"
    return False


def _is_any_port(value: Any) -> bool:
    return value is None or str(value).strip().lower() in {"", "any", "*"}


def _is_any_protocol(value: Any) -> bool:
    return value is None or str(value).strip().lower() in _ANY_PROTOCOL_VALUES


def _rule_interfaces(rule: dict[str, Any]) -> list[str]:
    value = rule.get("interface") or []
    if isinstance(value, str):
        value = value.split(",")
    return [str(i).strip().lower() for i in value if str(i).strip()]


def _ip_protocol_covers(earlier: Any, later: Any) -> bool:
    earlier_value = str(earlier or "inet").lower()
    later_value = str(later or "inet").lower()
    return earlier_value == "inet46" or earlier_value == later_value


def _looks_like_alias_reference(value: Any, known_interfaces: set[str]) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip().lstrip("!")
    if not name or not _NAME_RE.fullmatch(name):
        return None
    lowered = name.lower()
    if lowered in _IMPLICIT_NETWORK_NAMES or lowered in known_interfaces or _OPT_INTERFACE_RE.fullmatch(lowered):
        return None
    try:
        ipaddress.ip_network(name, strict=False)
        return None
    except ValueError:
        return name


def audit_firewall_rules(
    rules: list[dict[str, Any]],
    *,
    wan_interfaces: set[str] | None = None,
    aliases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Audit pfSense firewall rules for common security and hygiene issues.

    Checks: WAN any->any pass, services exposed to any source on WAN, WAN pass rules without
    protocol restriction, unlogged WAN blocks, rules made unreachable by an earlier catch-all
    rule (first match wins), references to aliases that do not exist (when aliases are
    given), disabled rules and missing descriptions.
    """
    wan = {w.lower() for w in (wan_interfaces or {"wan"})}
    alias_names = {str(a.get("name", "")) for a in aliases} if aliases is not None else None
    known_interfaces = {iface for rule in rules for iface in _rule_interfaces(rule)} | wan | {"lan"}
    issues: list[dict[str, Any]] = []
    catch_all_by_interface: dict[str, dict[str, Any]] = {}

    def add(rule_id: Any, severity: str, code: str, message: str) -> None:
        issues.append({"rule_id": rule_id, "severity": severity, "code": code, "message": message})

    for rule in rules:
        rule_id = rule.get("id")
        ifaces = _rule_interfaces(rule)
        on_wan = bool(wan.intersection(ifaces))
        rule_type = str(rule.get("type", "")).lower()
        descr = str(rule.get("descr") or "").strip()
        label = f"Rule {rule_id} ({descr or 'no description'})"
        is_logged = bool(rule.get("log"))
        is_floating = bool(rule.get("floating")) or len(ifaces) > 1

        if rule.get("disabled"):
            add(rule_id, "info", "DISABLED_RULE", f"{label} is disabled.")
            continue

        source_any = _is_any(rule.get("source"))
        destination_any = _is_any(rule.get("destination"))
        any_protocol = _is_any_protocol(rule.get("protocol"))
        any_dst_port = _is_any_port(rule.get("destination_port"))

        if not is_floating and len(ifaces) == 1:
            blocker = catch_all_by_interface.get(ifaces[0])
            if blocker and _ip_protocol_covers(blocker.get("ipprotocol"), rule.get("ipprotocol")):
                add(
                    rule_id,
                    "medium",
                    "UNREACHABLE_RULE",
                    f"{label} can never match: earlier rule {blocker.get('id')} on "
                    f"{ifaces[0]} already matches all traffic (first match wins).",
                )

        if rule_type == "pass" and on_wan and source_any and destination_any:
            add(rule_id, "critical", "WAN_ANY_ANY_PASS", f"Rule {rule_id} allows ANY source to ANY destination on WAN.")
        elif rule_type == "pass" and on_wan and source_any:
            port = rule.get("destination_port") or "all ports"
            add(
                rule_id,
                "medium",
                "WAN_EXPOSED_SERVICE",
                f"{label} exposes {rule.get('destination')} ({port}) on WAN to any source. "
                "Restrict the source if possible.",
            )

        if rule_type == "pass" and on_wan and any_protocol:
            add(rule_id, "medium", "WAN_PASS_ANY_PROTOCOL", f"{label} on WAN passes any protocol.")

        if rule_type in {"block", "reject"} and on_wan and not is_logged:
            add(rule_id, "low", "UNLOGGED_WAN_BLOCK", f"Block rule {label} on WAN has logging disabled.")

        if alias_names is not None:
            for field in ("source", "destination", "source_port", "destination_port"):
                reference = _looks_like_alias_reference(rule.get(field), known_interfaces)
                if reference and reference not in alias_names:
                    add(
                        rule_id,
                        "medium",
                        "UNKNOWN_ALIAS",
                        f"{label} references '{reference}' in {field}, which is not a known alias or interface.",
                    )

        if not descr:
            add(rule_id, "low", "MISSING_DESCRIPTION", f"Rule {rule_id} has no description.")

        if (
            not is_floating
            and len(ifaces) == 1
            and ifaces[0] not in catch_all_by_interface
            and source_any
            and destination_any
            and any_protocol
            and any_dst_port
            and _is_any_port(rule.get("source_port"))
            # A schedule limits when the rule applies and a tag limits what it matches,
            # so later rules can still match: such a rule is not a catch-all.
            and not rule.get("sched")
            and not rule.get("tagged")
        ):
            catch_all_by_interface[ifaces[0]] = rule

    severity_counts = Counter(issue["severity"] for issue in issues)
    return {
        "total_rules": len(rules),
        "issue_count": len(issues),
        "severity_counts": dict(severity_counts),
        "issues": issues,
    }
