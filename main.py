from __future__ import annotations

import argparse
import json
from typing import Any

from rich.console import Console
from rich.tree import Tree

from wazuh_terminal.client import create_clients
from wazuh_terminal.config import load_config
from wazuh_terminal.dashboard import collect_snapshot, run_dashboard, snapshot_data
from wazuh_terminal.errors import WazuhTerminalError
from wazuh_terminal.queries import (
    SEVERITIES,
    SearchOptions,
    build_search_body,
    build_stats_body,
    total_hits,
)
from wazuh_terminal.render import (
    agents_table,
    console,
    normalize_agents,
    normalize_hits,
    print_json,
    render_search,
    stats_table,
)


def add_output(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")


def add_search_options(parser: argparse.ArgumentParser, findings: bool) -> None:
    parser.add_argument("--since", default="24h", help="relative range such as 30m, 24h, or 7d")
    parser.add_argument("--agent-id")
    parser.add_argument("--rule-id", help="findings only")
    parser.add_argument("--severity", choices=SEVERITIES, help="findings only")
    parser.add_argument("--page", type=int, default=1)
    parser.add_argument("--limit", type=int, default=20)
    if not findings:
        parser.epilog = "Rule and severity fields exist only in findings; use alerts for those filters."
    add_output(parser)


def dict_to_tree(data: Any, tree: Tree, key: str | None = None) -> None:
    """Recursively converts nested dictionaries and lists into a beautiful visual Tree."""
    label = f"[bold blue]{key}[/bold blue]: " if key else ""
    
    if isinstance(data, dict):
        branch = tree.add(label + "[bold yellow]{}[/bold yellow]")
        for k, v in data.items():
            dict_to_tree(v, branch, k)
    elif isinstance(data, list):
        branch = tree.add(label + "[bold cyan][][/bold cyan]")
        for i, item in enumerate(data):
            dict_to_tree(item, branch, f"[{i}]")
    else:
        # Highlight values based on type
        if isinstance(data, bool):
            val_str = f"[bold magenta]{data}[/bold magenta]"
        elif isinstance(data, (int, float)):
            val_str = f"[green]{data}[/green]"
        elif str(data).startswith("http"):
            val_str = f"[underline sky_blue3]{data}[/underline sky_blue3]"
        else:
            val_str = f"[white]\"{data}\"[/white]"
        tree.add(label + val_str)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        description="Read-only Wazuh 5 terminal client",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    commands = root.add_subparsers(dest="command", required=True)

    status = commands.add_parser("status", help="show API health and discovered sources")
    add_output(status)

    agents = commands.add_parser("agents", help="list paginated agents")
    agents.add_argument("--page", type=int, default=1)
    agents.add_argument("--limit", type=int, default=50)
    add_output(agents)

    alerts = commands.add_parser("alerts", help="search Wazuh findings")
    add_search_options(alerts, findings=True)

    events = commands.add_parser("events", help="search normalized historical events")
    add_search_options(events, findings=False)

    stats = commands.add_parser("stats", help="aggregate findings")
    stats.add_argument("--since", default="24h")
    add_output(stats)

    dashboard = commands.add_parser("dashboard", help="show the terminal dashboard")
    dashboard.add_argument("--since", default="24h")
    dashboard.add_argument("--live", action="store_true")
    dashboard.add_argument("--interval", type=int)
    add_output(dashboard)

    # Phase 2 Extractor Parser Configuration
    extract = commands.add_parser("extract", help="deep raw log extraction")
    extract.add_argument(
        "--source",
        choices=["findings", "events", "raw_events"],
        required=True,
        help="the target data index source",
    )
    extract.add_argument(
        "--since",
        default="24h",
        help="relative time range duration (e.g. 24h, 7d)",
    )
    extract.add_argument(
        "--output",
        default="extracted_logs.jsonl",
        help="output path for raw JSONL file",
    )
    extract.add_argument(
        "--limit",
        type=int,
        default=5000,
        help="maximum records to save",
    )

    # Phase 2 Visualizer Parser Configuration
    view = commands.add_parser("view", help="render JSONL files as a beautiful structured Tree")
    view.add_argument(
        "--file",
        default="extracted_logs.jsonl",
        help="the JSONL file path to load",
    )
    view.add_argument(
        "--limit",
        type=int,
        default=3,
        help="number of logs to display starting from the top",
    )
    return root


def status_payload(manager: Any, indexer: Any) -> dict[str, Any]:
    manager_info = manager.info()
    cluster_status = manager.cluster_status()
    indexer_info = indexer.info()
    health = indexer.health()
    discovery = indexer.discover()
    api_version = str(manager_info.get("data", {}).get("api_version", "unknown"))
    warnings = []
    if not api_version.startswith("5."):
        warnings.append(f"Manager API version {api_version} is outside the requested Wazuh 5 line.")
    if not discovery["findings"]:
        warnings.append("No Wazuh 5 findings backing indices were discovered.")
    if not discovery["events"]:
        warnings.append("No normalized Wazuh 5 event backing indices were discovered.")
    return {
        "command": "status",
        "manager": manager_info.get("data", manager_info),
        "manager_cluster": cluster_status.get("data", cluster_status),
        "indexer": indexer_info,
        "indexer_health": health,
        "sources": {
            key: [
                {"name": item.name, "documents": item.documents}
                for item in values
            ]
            for key, values in discovery.items()
        },
        "warnings": warnings,
    }


def render_status(payload: dict[str, Any]) -> None:
    table = __import__("rich.table", fromlist=["Table"]).Table("Check", "Value")
    manager = payload["manager"]
    indexer = payload["indexer"]
    health = payload["indexer_health"]
    table.add_row("Manager API", f"{manager.get('api_version', 'unknown')} on {manager.get('hostname', 'unknown')}")
    table.add_row("Indexer", f"{indexer.get('version', {}).get('distribution', 'unknown')} {indexer.get('version', {}).get('number', 'unknown')}")
    table.add_row("Indexer health", str(health.get("status", "unknown")))
    for key, values in payload["sources"].items():
        documents = sum(int(item["documents"]) for item in values)
        table.add_row(key, f"{len(values)} indices | {documents} documents")
    console.print(table)
    for warning in payload["warnings"]:
        console.print(f"[yellow]Warning:[/yellow] {warning}")


def search_options(args: argparse.Namespace, kind: str) -> SearchOptions:
    return SearchOptions(
        kind=kind,
        since=args.since,
        agent_id=args.agent_id,
        rule_id=args.rule_id,
        severity=args.severity,
        page=args.page,
        limit=args.limit,
    )


def main() -> int:
    args = parser().parse_args()
    try:
        config = load_config()
        manager, indexer = create_clients(config)

        if args.command == "status":
            payload = status_payload(manager, indexer)
            print_json(payload) if args.json else render_status(payload)
            return 0

        if args.command == "agents":
            raw = manager.agents(args.page, args.limit)
            items = normalize_agents(raw)
            total = int(raw.get("data", {}).get("total_affected_items", len(items)))
            payload = {
                "command": "agents",
                "page": args.page,
                "page_size": args.limit,
                "total": total,
                "items": items,
            }
            if args.json:
                print_json(payload)
            else:
                console.print(agents_table(items, f"Page {args.page} | {total} total"))
            return 0

        if args.command in {"alerts", "events"}:
            options = search_options(args, args.command)
            result = indexer.search(
                "findings" if args.command == "alerts" else "events",
                build_search_body(options),
            )
            records = normalize_hits(result, args.command)
            payload = {
                "command": args.command,
                "page": args.page,
                "page_size": args.limit,
                "total": total_hits(result),
                "items": records,
            }
            if args.json:
                print_json(payload)
            else:
                render_search(result, args.command, args.page, args.limit)
            return 0

        if args.command == "stats":
            result = indexer.search("findings", build_stats_body(args.since))
            if args.json:
                print_json({"command": "stats", "aggregations": result.get("aggregations", {})})
            else:
                console.print(stats_table(result, "by_severity", "Findings by severity"))
                console.print(stats_table(result, "by_agent", "Findings by endpoint"))
                console.print(stats_table(result, "by_rule", "Findings by rule"))
            return 0

        if args.command == "dashboard":
            interval = args.interval or config.refresh_seconds
            if interval < 5:
                raise WazuhTerminalError("Dashboard interval must be at least five seconds.")
            if args.live and args.json:
                raise WazuhTerminalError("JSON mode is a snapshot. Remove --live or remove --json.")
            if args.json:
                print_json(snapshot_data(collect_snapshot(manager, indexer, args.since)))
            else:
                run_dashboard(console, manager, indexer, args.since, args.live, interval)
            return 0

        # Phase 2 Extractor Execution Block
        if args.command == "extract":
            from datetime import datetime, timezone
            from wazuh_terminal.extractor import LogExtractor, export_to_jsonl

            console.print(f"[bold blue]Starting deep extraction on source: {args.source}...[/]")
            extractor = LogExtractor(indexer)
            record_stream = extractor.extract_stream(source=args.source, since=args.since)

            saved_count = export_to_jsonl(record_stream, args.output, args.limit)
            console.print(
                f"[bold green]Successfully saved {saved_count} raw documents to {args.output} at {datetime.now(timezone.utc).isoformat()} UTC[/]"
            )
            return 0

        # Phase 2 Structured Tree Viewer Block
        if args.command == "view":
            try:
                with open(args.file, "r", encoding="utf-8") as f:
                    lines = [f.readline() for _ in range(args.limit)]
                    lines = [line.strip() for line in lines if line.strip()]
            except FileNotFoundError:
                raise WazuhTerminalError(f"Log file not found: {args.file}. Run 'extract' first!")

            if not lines:
                console.print("[yellow]The specified log file is empty.[/]")
                return 0

            for index, line in enumerate(lines, 1):
                try:
                    data = json.loads(line)
                except json.JSONDecodeError as err:
                    raise WazuhTerminalError(f"Failed to parse line {index} as valid JSON: {err}")

                root_tree = Tree(f"[bold green]Document #{index} ({data.get('_id', 'unknown')})[/bold green]")
                dict_to_tree(data, root_tree)
                console.print(root_tree)
                console.print("-" * console.width)
            return 0

        raise WazuhTerminalError(f"Unknown command: {args.command}")
    except WazuhTerminalError as error:
        if getattr(args, "json", False):
            print_json({"error": str(error), "command": getattr(args, "command", None)})
        else:
            Console(stderr=True).print(f"[bold red]Error:[/bold red] {error}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
