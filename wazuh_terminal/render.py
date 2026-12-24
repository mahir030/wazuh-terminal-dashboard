from __future__ import annotations

import json
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .queries import total_hits


console = Console()


def nested(data: dict[str, Any], *keys: str, default: Any = "-") -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return default
        current = current[key]
    return current if current not in (None, "", []) else default


def print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def normalize_agents(payload: dict[str, Any]) -> list[dict[str, Any]]:
    items = payload.get("data", {}).get("affected_items", [])
    normalized = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        groups = item.get("group", [])
        normalized.append(
            {
                "id": item.get("id", "-"),
                "name": item.get("name", "-"),
                "ip": item.get("ip", "-"),
                "status": item.get("status", "-"),
                "version": item.get("version", "-"),
                "groups": groups if isinstance(groups, list) else [groups],
                "os_name": nested(item, "os", "name"),
                "os_version": nested(item, "os", "version"),
                "os_arch": nested(item, "os", "arch"),
                "last_keepalive": item.get("lastKeepAlive", "-"),
            }
        )
    return normalized


def _status_text(value: str) -> Text:
    colors = {
        "active": "green",
        "disconnected": "red",
        "pending": "yellow",
        "never_connected": "magenta",
    }
    return Text(value, style=colors.get(value, "white"))


def agents_table(items: list[dict[str, Any]], caption: str | None = None) -> Table:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, caption=caption)
    for heading in ("ID", "Name", "Status", "IP", "OS", "Wazuh", "Groups"):
        table.add_column(heading, no_wrap=heading in {"ID", "Status"})
    for item in items:
        table.add_row(
            str(item["id"]),
            str(item["name"]),
            _status_text(str(item["status"])),
            str(item["ip"]),
            f"{item['os_name']} {item['os_version']} ({item['os_arch']})",
            str(item["version"]),
            ", ".join(str(group) for group in item["groups"]) or "-",
        )
    if not items:
        table.add_row("-", "No agents returned", "-", "-", "-", "-", "-")
    return table


def normalize_hits(result: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    hits = result.get("hits", {}).get("hits", [])
    records: list[dict[str, Any]] = []
    for hit in hits if isinstance(hits, list) else []:
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source", {})
        if not isinstance(source, dict):
            source = {}
        rule_title = nested(source, "wazuh", "rule", "title")
        message = source.get("message") or source.get("event", {}).get("action")
        if not message and rule_title != "-":
            message = rule_title
        records.append(
            {
                "document_id": hit.get("_id", "-"),
                "index": hit.get("_index", "-"),
                "event_id": nested(source, "wazuh", "event", "id"),
                "timestamp": source.get("@timestamp", "-"),
                "agent_id": nested(source, "wazuh", "agent", "id"),
                "agent_name": nested(source, "wazuh", "agent", "name"),
                "rule_id": nested(source, "wazuh", "rule", "id") if kind == "alerts" else "-",
                "rule_title": rule_title if kind == "alerts" else "-",
                "severity": nested(source, "wazuh", "rule", "level") if kind == "alerts" else "-",
                "message": message or "No human-readable message",
            }
        )
    return records


def records_table(records: list[dict[str, Any]], kind: str, caption: str | None = None) -> Table:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, caption=caption)
    table.add_column("Time", no_wrap=True)
    table.add_column("Agent", no_wrap=True)
    if kind == "alerts":
        table.add_column("Severity", no_wrap=True)
        table.add_column("Rule", no_wrap=True)
    table.add_column("Message", overflow="fold")
    severity_colors = {
        "informational": "cyan",
        "low": "green",
        "medium": "yellow",
        "high": "red",
        "critical": "bold white on red",
    }
    for record in records:
        row = [str(record["timestamp"]), f"{record['agent_name']} ({record['agent_id']})"]
        if kind == "alerts":
            severity = str(record["severity"])
            row.extend(
                [
                    Text(severity, style=severity_colors.get(severity, "white")),
                    f"{record['rule_title']} ({record['rule_id']})",
                ]
            )
        row.append(str(record["message"]))
        table.add_row(*row)
    if not records:
        span = 5 if kind == "alerts" else 3
        table.add_row(*(["No matching data"] + [""] * (span - 1)))
    return table


def stats_table(result: dict[str, Any], key: str, title: str) -> Table:
    table = Table("Value", "Count", title=title, box=box.SIMPLE, expand=True)
    buckets = result.get("aggregations", {}).get(key, {}).get("buckets", [])
    for bucket in buckets if isinstance(buckets, list) else []:
        table.add_row(str(bucket.get("key", "-")), str(bucket.get("doc_count", 0)))
    if not buckets:
        table.add_row("No data", "0")
    return table


def render_search(result: dict[str, Any], kind: str, page: int, limit: int) -> list[dict[str, Any]]:
    records = normalize_hits(result, kind)
    total = total_hits(result)
    console.print(records_table(records, kind, f"Page {page} | {total} total | {limit} per page"))
    return records
