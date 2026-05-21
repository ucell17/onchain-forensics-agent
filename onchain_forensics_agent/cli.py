"""CLI interface for the On-Chain Forensics Agent."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

from .agents.cluster_analyzer import ClusterAnalyzerAgent
from .agents.fund_tracer import FundTracerAgent
from .agents.mixer_detector import MixerDetectorAgent
from .agents.report_generator import ReportGeneratorAgent
from .agents.sanctions_scanner import SanctionsScannerAgent
from .agents.wallet_profiler import WalletProfilerAgent
from .core.config import ForensicsConfig
from .core.models import Investigation, RiskLevel
from .dashboard.monitor import InvestigationDashboard

logger = logging.getLogger(__name__)


def create_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="onchain-forensics",
        description="On-Chain Forensics Agent — Blockchain investigation toolkit",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Set logging level",
    )
    parser.add_argument(
        "--config",
        help="Path to configuration file (JSON)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # investigate command
    inv_parser = subparsers.add_parser("investigate", help="Run a full investigation on an address")
    inv_parser.add_argument("address", help="Target address to investigate")
    inv_parser.add_argument("--depth", type=int, default=10, help="Trace depth")
    inv_parser.add_argument("--output", help="Output file path")

    # trace command
    trace_parser = subparsers.add_parser("trace", help="Trace fund flows from an address")
    trace_parser.add_argument("address", help="Starting address")
    trace_parser.add_argument("--depth", type=int, default=10, help="Trace depth")
    trace_parser.add_argument("--token", help="Filter by token address/symbol")
    trace_parser.add_argument("--direction", choices=["forward", "backward", "both"], default="forward")

    # cluster command
    cluster_parser = subparsers.add_parser("cluster", help="Analyze wallet clusters")
    cluster_parser.add_argument("--addresses", nargs="+", help="Addresses to analyze")
    cluster_parser.add_argument("--transactions-file", help="JSON file with transactions")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Scan addresses against sanctions lists")
    scan_parser.add_argument("addresses", nargs="+", help="Addresses to scan")

    # report command
    report_parser = subparsers.add_parser("report", help="Generate a report from investigation data")
    report_parser.add_argument("--investigation-file", help="JSON file with investigation data")
    report_parser.add_argument("--format", choices=["json", "markdown"], default="json")
    report_parser.add_argument("--output", help="Output file path")

    # dashboard command
    subparsers.add_parser("dashboard", help="Launch the investigation dashboard")

    return parser


async def run_investigate(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Run a full investigation on an address."""
    profiler = WalletProfilerAgent(config)
    tracer = FundTracerAgent(config)
    mixer = MixerDetectorAgent(config)
    sanctions = SanctionsScannerAgent(config)
    report_gen = ReportGeneratorAgent(config)

    address = args.address.lower()
    inv_id = f"inv-{uuid.uuid4().hex[:8]}"

    investigation = Investigation(
        investigation_id=inv_id,
        target_address=address,
    )

    # Step 1: Profile wallet
    print(f"[*] Profiling wallet {address}...")
    profile = await profiler.profile_wallet(address)
    investigation.risk_score = profile.risk_score

    # Step 2: Sanctions scan
    print("[*] Running sanctions scan...")
    sanctions_result = await sanctions.scan_address(address)
    if sanctions_result["sanctioned"]:
        investigation.sanctions_hit = True
        for finding in sanctions_result["findings"]:
            investigation.add_finding(finding)

    # Step 3: Mixer detection
    print("[*] Analyzing mixer interactions...")
    mixer_result = await mixer.analyze(address, [])
    if mixer_result["mixer_interaction_count"] > 0:
        investigation.mixer_usage = True
        for finding in mixer_result["findings"]:
            investigation.add_finding(finding)

    # Step 4: Fund tracing
    print(f"[*] Tracing funds (depth={args.depth})...")
    trace_result = await tracer.trace_funds(address, max_depth=args.depth)
    investigation.fund_sources = trace_result["sources"]
    investigation.fund_destinations = trace_result["destinations"]
    investigation.fund_flows = trace_result["flows"]
    investigation.total_funds_traced = trace_result["total_volume"]
    investigation.trace_depth = trace_result["max_hops"]

    if trace_result.get("layering_detected"):
        from .core.models import Finding as F, FindingSeverity as FS
        investigation.add_finding(F(
            id="layering-detected",
            title="Layering pattern detected",
            description="Fund flow analysis detected potential layering activity",
            severity=FS.WARNING,
        ))

    # Step 5: Generate report
    investigation.status = "completed"
    investigation.completed_at = datetime.now(timezone.utc)

    print("[*] Generating report...")
    report = await report_gen.generate_report(investigation, {address: profile})

    output = report_gen.to_json(report)
    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"[+] Report saved to {args.output}")
    else:
        print(output)


async def run_trace(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Trace fund flows."""
    from .tracers.flow_tracer import FlowTracer

    tracer = FlowTracer(config)
    result = await tracer.trace(args.address, [], args.depth, args.direction, args.token)

    print(f"Traced {len(result.flows)} flows from {args.address}")
    print(f"  Sources: {result.source_addresses[:10]}")
    print(f"  Destinations: {result.destination_addresses[:10]}")
    print(f"  Total volume: {result.total_volume:.4f} ETH")
    print(f"  Max depth: {result.max_depth_reached}")


async def run_cluster(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Analyze wallet clusters."""
    analyzer = ClusterAnalyzerAgent(config)
    transactions: list[dict[str, Any]] = []

    if args.transactions_file:
        with open(args.transactions_file) as f:
            transactions = json.load(f)

    clusters = await analyzer.analyze_clusters(transactions)

    print(f"Found {len(clusters)} clusters:")
    for cluster in clusters:
        print(f"  [{cluster.cluster_id}] {cluster.size} addresses, confidence={cluster.confidence:.2f}")
        print(f"    Characteristics: {', '.join(cluster.shared_characteristics)}")


async def run_scan(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Scan addresses against sanctions lists."""
    scanner = SanctionsScannerAgent(config)
    result = await scanner.scan_addresses(args.addresses)

    print(f"Scanned {result['total_scanned']} addresses:")
    print(f"  Flagged: {result['flagged']}")
    print(f"  Clean: {result['clean']}")

    for r in result["results"]:
        if r["sanctioned"]:
            print(f"  [!] {r['address']}: {', '.join(h['list'] for h in r['sanctions_hits'])}")


async def run_report(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Generate report from investigation data."""
    report_gen = ReportGeneratorAgent(config)

    if args.investigation_file:
        with open(args.investigation_file) as f:
            data = json.load(f)
        investigation = Investigation(**data)
    else:
        investigation = Investigation(
            investigation_id="demo-001",
            target_address="0x" + "0" * 40,
        )

    report = await report_gen.generate_report(investigation)

    if args.format == "markdown":
        output = report_gen.to_markdown(report)
    else:
        output = report_gen.to_json(report)

    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"[+] Report saved to {args.output}")
    else:
        print(output)


async def run_dashboard(args: argparse.Namespace, config: ForensicsConfig) -> None:
    """Launch investigation dashboard."""
    dashboard = InvestigationDashboard()
    print(dashboard.render_ascii_dashboard())


async def async_main(argv: list[str] | None = None) -> None:
    """Async entry point."""
    parser = create_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config = ForensicsConfig()

    commands = {
        "investigate": run_investigate,
        "trace": run_trace,
        "cluster": run_cluster,
        "scan": run_scan,
        "report": run_report,
        "dashboard": run_dashboard,
    }

    if args.command in commands:
        await commands[args.command](args, config)
    else:
        parser.print_help()


def main(argv: list[str] | None = None) -> None:
    """Synchronous entry point."""
    asyncio.run(async_main(argv))


if __name__ == "__main__":
    main()
