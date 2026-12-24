from __future__ import annotations

from dataclasses import asdict, dataclass
import time
from typing import Any

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .client import IndexerClient, ManagerClient
from .errors import WazuhTerminalError
from .queries import SearchOptions, build_search_body, build_stats_body
from .render import agents_table, normalize_agents, normalize_hits, records_table, stats_table


@dataclass
class DashboardSnapshot:
    manager_version: str
    manager_host: str
    agent_summary: dict[str, Any]
    agents: list[dict[str, Any]]
    indexer_status: str
    sources: dict[str, int]
    alerts: list[dict[str, Any]]
    stats: dict[str, Any]


def collect_snapshot(
    manager: ManagerClient,
    indexer: IndexerClient,
    since: str,
) -> DashboardSnapshot:
    manager_info = manager.info().get("data", {})
    summary = manager.agent_summary().get("data", {})
    agents = normalize_agents(manager.agents(page=1, limit=10))
    health = indexer.health()
    discovery = indexer.discover()
    alerts = normalize_hits(
        indexer.search(
            "findings",
            build_search_body(SearchOptions(kind="alerts", since=since, limit=12)),
        ),
        "alerts",
    )
    stats = indexer.search("findings", build_stats_body(since))
    return DashboardSnapshot(
        manager_version=str(manager_info.get("api_version", "unknown")),
        manager_host=str(manager_info.get("hostname", "unknown")),
        agent_summary=summary if isinstance(summary, dict) else {},
        agents=agents,
        indexer_status=str(health.get("status", "unknown")),
        sources={name: len(values) for name, values in discovery.items()},
        alerts=alerts,
        stats=stats,
    )


def snapshot_data(snapshot: DashboardSnapshot) -> dict[str, Any]:
    return asdict(snapshot)


def _event_key(record: dict[str, Any]) -> str:
    event_id = str(record.get("event_id", "-"))
    return event_id if event_id != "-" else str(record.get("document_id", "-"))


def merge_alert_history(
    history: list[dict[str, Any]],
    seen: set[str],
    incoming: list[dict[str, Any]],
    maximum: int = 20,
) -> None:
    for record in reversed(incoming):
        key = _event_key(record)
        if key in seen:
            continue
        seen.add(key)
        history.insert(0, record)
    del history[maximum:]


def build_layout(
    snapshot: DashboardSnapshot,
    interval: int | None = None,
    last_error: str | None = None,
) -> Layout:
    status_counts = snapshot.agent_summary.get("status", {})
    active = status_counts.get("active", 0) if isinstance(status_counts, dict) else 0
    total = sum(status_counts.values()) if isinstance(status_counts, dict) else len(snapshot.agents)
    source_text = " | ".join(f"{name}: {count}" for name, count in snapshot.sources.items())

    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    layout["body"].split_row(
        Layout(name="agents", ratio=1),
        Layout(name="right", ratio=2),
    )
    layout["right"].split_column(
        Layout(name="alerts", ratio=2),
        Layout(name="stats", ratio=1),
    )

    header = Text.assemble(
        ("Wazuh Terminal Dashboard\n", "bold cyan"),
        f"Manager {snapshot.manager_version} on {snapshot.manager_host} | ",
        (f"Indexer {snapshot.indexer_status}", "green" if snapshot.indexer_status == "green" else "yellow"),
        f" | Agents {active}/{total} active\n{source_text}",
    )
    layout["header"].update(Panel(header, border_style="cyan"))
    layout["agents"].update(Panel(agents_table(snapshot.agents), title="Endpoints"))
    layout["alerts"].update(
        Panel(records_table(snapshot.alerts, "alerts"), title="Recent findings")
    )

    stats_grid = Table.grid(expand=True)
    stats_grid.add_column(ratio=1)
    stats_grid.add_column(ratio=1)
    stats_grid.add_column(ratio=1)
    stats_grid.add_row(
        stats_table(snapshot.stats, "by_severity", "Severity"),
        stats_table(snapshot.stats, "by_agent", "Endpoint"),
        stats_table(snapshot.stats, "by_rule", "Rule"),
    )
    layout["stats"].update(Panel(stats_grid, title="Finding summaries"))

    mode = "static snapshot" if interval is None else f"refresh every {interval}s | Ctrl-C to stop"
    footer = Text(mode, style="dim")
    if last_error:
        footer.append(f"\nLast refresh failed: {last_error}", style="bold red")
    layout["footer"].update(Panel(footer, border_style="blue"))
    return layout


def run_dashboard(
    console: Console,
    manager: ManagerClient,
    indexer: IndexerClient,
    since: str,
    live_mode: bool,
    interval: int,
) -> DashboardSnapshot:
    snapshot = collect_snapshot(manager, indexer, since)
    if not live_mode:
        console.print(build_layout(snapshot))
        return snapshot

    history: list[dict[str, Any]] = []
    seen: set[str] = set()
    merge_alert_history(history, seen, snapshot.alerts)
    snapshot.alerts = list(history)

    try:
        with Live(
            build_layout(snapshot, interval),
            console=console,
            screen=True,
            auto_refresh=False,
        ) as live:
            while True:
                time.sleep(interval)
                last_error = None
                try:
                    updated = collect_snapshot(manager, indexer, since)
                    merge_alert_history(history, seen, updated.alerts)
                    updated.alerts = list(history)
                    snapshot = updated
                except WazuhTerminalError as error:
                    last_error = str(error)
                live.update(
                    build_layout(snapshot, interval, last_error),
                    refresh=True,
                )
    except KeyboardInterrupt:
        pass
    console.print("Live dashboard stopped cleanly.")
    return snapshot
