from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .errors import ValidationError


DURATION = re.compile(r"^[1-9][0-9]*[smhdw]$")
SEVERITIES = ("informational", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class SearchOptions:
    kind: str
    since: str = "24h"
    agent_id: str | None = None
    rule_id: str | None = None
    severity: str | None = None
    page: int = 1
    limit: int = 20


def _validate(options: SearchOptions) -> None:
    if options.kind not in {"alerts", "events"}:
        raise ValidationError("Search kind must be alerts or events.")
    if not DURATION.fullmatch(options.since):
        raise ValidationError("Time range must look like 30m, 24h, or 7d.")
    if options.page < 1 or options.limit < 1 or options.limit > 200:
        raise ValidationError("Page must be positive and limit must be between 1 and 200.")
    offset = (options.page - 1) * options.limit
    if offset + options.limit > 10_000:
        raise ValidationError("This page exceeds OpenSearch's 10,000-result window.")
    if options.severity and options.severity not in SEVERITIES:
        raise ValidationError(f"Severity must be one of: {', '.join(SEVERITIES)}.")
    if options.kind == "events" and (options.rule_id or options.severity):
        raise ValidationError(
            "Rule and severity filters belong to Wazuh findings. Use the alerts command for those filters."
        )


def filters_for(options: SearchOptions) -> list[dict[str, Any]]:
    _validate(options)
    filters: list[dict[str, Any]] = [
        {"range": {"@timestamp": {"gte": f"now-{options.since}", "lte": "now"}}}
    ]
    if options.agent_id:
        filters.append({"term": {"wazuh.agent.id": options.agent_id}})
    if options.rule_id:
        filters.append({"term": {"wazuh.rule.id": options.rule_id}})
    if options.severity:
        filters.append({"term": {"wazuh.rule.level": options.severity}})
    return filters


def build_search_body(options: SearchOptions) -> dict[str, Any]:
    fields = [
        "@timestamp",
        "message",
        "event.action",
        "wazuh.event.id",
        "wazuh.agent.id",
        "wazuh.agent.name",
    ]
    if options.kind == "alerts":
        fields.extend(
            ["wazuh.rule.id", "wazuh.rule.title", "wazuh.rule.level"]
        )
    return {
        "from": (options.page - 1) * options.limit,
        "size": options.limit,
        "track_total_hits": True,
        "_source": fields,
        "query": {"bool": {"filter": filters_for(options)}},
        "sort": [
            {"@timestamp": {"order": "desc"}},
            {"wazuh.event.id": {"order": "asc"}},
        ],
    }


def build_stats_body(since: str) -> dict[str, Any]:
    options = SearchOptions(kind="alerts", since=since, limit=1)
    return {
        "size": 0,
        "query": {"bool": {"filter": filters_for(options)}},
        "aggs": {
            "by_severity": {
                "terms": {"field": "wazuh.rule.level", "size": 10}
            },
            "by_agent": {
                "terms": {"field": "wazuh.agent.name", "size": 10}
            },
            "by_rule": {
                "terms": {"field": "wazuh.rule.title", "size": 10}
            },
        },
    }


def total_hits(result: dict[str, Any]) -> int:
    total = result.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value", 0) or 0)
    return int(total or 0)
