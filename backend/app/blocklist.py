"""Safe blocklist rendering helpers; generated commands are never executed."""

from __future__ import annotations

import ipaddress
from typing import Any


def filter_allowed(records: list[dict[str, Any]], allowlist: dict[str, list[str]]) -> list[str]:
    """Return unique valid IP addresses excluding configured exact IPs and CIDRs."""
    excluded = set(allowlist.get("ips", []))
    networks = []
    for value in allowlist.get("cidrs", []):
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    result, seen = [], set()
    for record in records:
        value = record.get("ip", "")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if value in excluded or any(address in network for network in networks) or value in seen:
            continue
        result.append(value)
        seen.add(value)
    return result


def format_blocklist(ips: list[str], output_format: str) -> str:
    """Render plain addresses or firewall snippets for human review."""
    for address in ips:
        ipaddress.ip_address(address)
    if output_format == "plain":
        return "\n".join(ips)
    if output_format == "nginx":
        return "\n".join(f"deny {address};" for address in ips)
    if output_format == "iptables":
        return "\n".join(f"iptables -A INPUT -s {address} -j DROP" for address in ips)
    if output_format == "nftables":
        return "\n".join(f"add element inet filter blocklist {{ {address} }}" for address in ips)
    if output_format == "fail2ban":
        escaped = [address.replace(".", r"\.") if ":" not in address else address for address in ips]
        return "[Definition]\nfailregex = ^.*(?P<host>(?:" + "|".join(escaped) + ")).*$\nignoreregex =\n"
    raise ValueError(f"Unsupported blocklist format {output_format!r}")
