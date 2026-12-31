from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .client import IndexerClient, JsonObject


class LogStreamer:
    def __init__(self, indexer: IndexerClient, console: Console) -> None:
        self.indexer = indexer
        self.console = console
        self.last_timestamp: str | None = None
        self.seen_ids: set[str] = set()

    def build_stream_query(self, source: str, severity_filter: str | None = None) -> JsonObject:
        """Builds a query to fetch only logs newer than our last seen timestamp watermark."""
        must_conditions: list[JsonObject] = []

        # Use watermark filter if we have one, otherwise default to past 5 minutes to start
        if self.last_timestamp:
            must_conditions.append({
                "range": {
                    "@timestamp": {
                        "gt": self.last_timestamp,
                        "format": "strict_date_optional_time"
                    }
                }
            })
        else:
            must_conditions.append({
                "range": {
                    "@timestamp": {
                        "gte": "now-5m",
                        "format": "strict_date_optional_time"
                    }
                }
            })

        # Add optional severity filter if streaming findings
        if source == "findings" and severity_filter:
            must_conditions.append({
                "term": {
                    "wazuh.rule.level": severity_filter.lower()
                }
            })

        return {
            "size": 100,
            "query": {
                "bool": {
                    "must": must_conditions
                }
            },
            "sort": [
                {"@timestamp": "asc"}
            ]
        }

    def format_log_card(self, doc: JsonObject) -> Panel:
        """Formats a single raw log document as an attractive, scroll-friendly card panel."""
        source_data = doc.get("_source", {})
        timestamp = source_data.get("@timestamp", "unknown-time")
        message = source_data.get("message", "No message payload.")
        
        # Extract rule metadata
        rule_meta = source_data.get("wazuh", {}).get("rule", {})
        rule_id = rule_meta.get("id", "N/A")
        rule_title = rule_meta.get("title", "Generic Event")
        severity = str(rule_meta.get("level", "info")).upper()

        # Determine color theme based on severity
        color = "white"
        if severity == "HIGH":
            color = "bold red"
        elif severity == "MEDIUM":
            color = "bold yellow"
        elif severity == "LOW":
            color = "bold green"

        # Build card headers and details
        agent_name = source_data.get("wazuh", {}).get("agent", {}).get("name", "Localhost")
        location = source_data.get("wazuh", {}).get("protocol", {}).get("location", "system")

        header_text = Text()
        header_text.append(f"[{timestamp}] ", style="dim")
        header_text.append(f"Agent: {agent_name} ", style="bold blue")
        header_text.append(f"| Rule {rule_id}: {rule_title} ", style="cyan")
        header_text.append(f"| {severity}", style=color)

        body_text = Text(f"\nLocation: {location}\nMessage: {message}", style="white")
        header_text.append(body_text)

        return Panel(
            header_text,
            border_style=color.replace("bold ", ""),
            expand=False
        )

    def stream_logs(self, source: str, interval: int = 2, severity_filter: str | None = None) -> None:
        """Main non-blocking run loop that polls the database and appends logs to stdout."""
        # Resolve index category target
        resolved_index = source
        if source == "findings":
            resolved_index = "wazuh-findings-v5-*"
        elif source == "events":
            resolved_index = "wazuh-events-v5-*"
        elif source == "raw_events":
            resolved_index = "wazuh-events-raw-v5-*"

        self.console.print(f"[bold green]Connected! Tail-streaming {source}... (Press Ctrl+C to exit)[/]")
        self.console.print("=" * self.console.width)

        try:
            while True:
                query = self.build_stream_query(source, severity_filter)
                result = self.indexer.search(resolved_index, query)
                hits = result.get("hits", {}).get("hits", [])

                new_logs_processed = False
                for hit in hits:
                    doc_id = hit.get("_id", "")
                    doc_timestamp = hit.get("_source", {}).get("@timestamp")

                    # Prevent printing duplicate entries inside same timestamp window
                    if doc_id in self.seen_ids:
                        continue

                    # Render card and scroll it onto screen
                    card = self.format_log_card(hit)
                    self.console.print(card)
                    
                    # Track latest watermarks
                    self.seen_ids.add(doc_id)
                    if doc_timestamp:
                        self.last_timestamp = doc_timestamp
                        new_logs_processed = True

                # Clean up ID cache periodically to prevent unbounded memory growth
                if new_logs_processed and len(self.seen_ids) > 1000:
                    self.seen_ids = {list(self.seen_ids)[-100:]}

                time.sleep(interval)

        except KeyboardInterrupt:
            self.console.print(f"\n[bold yellow]Streaming paused. Tailing session ended at {datetime.now(timezone.utc).isoformat()} UTC[/]")
