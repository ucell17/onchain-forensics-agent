"""ReportGeneratorAgent — Generates investigation reports with evidence chains and risk scoring."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import (
    ClusterGroup,
    Finding,
    FindingSeverity,
    FundFlow,
    Investigation,
    RiskLevel,
    WalletProfile,
)

logger = logging.getLogger(__name__)


class ReportGeneratorAgent:
    """Generates comprehensive investigation reports with evidence chains, risk scoring,
    and visual fund flow representations."""

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()

    async def generate_report(
        self,
        investigation: Investigation,
        wallet_profiles: Optional[dict[str, WalletProfile]] = None,
    ) -> dict[str, Any]:
        """Generate a full investigation report.

        Args:
            investigation: The investigation to report on.
            wallet_profiles: Optional wallet profile data for enrichment.

        Returns:
            Complete report as a dictionary.
        """
        profiles = wallet_profiles or {}

        report = {
            "meta": self._build_metadata(investigation),
            "executive_summary": self._build_executive_summary(investigation),
            "risk_assessment": self._build_risk_assessment(investigation),
            "findings": self._format_findings(investigation.findings),
            "fund_flow_analysis": self._build_fund_flow_analysis(investigation),
            "cluster_analysis": self._build_cluster_analysis(investigation),
            "wallet_profiles": self._build_wallet_profiles(investigation, profiles),
            "evidence_chain": self._build_evidence_chain(investigation),
            "recommendations": self._build_recommendations(investigation),
            "visual_fund_flow": self._build_visual_flow(investigation),
        }

        logger.info(
            "Generated report for %s: risk=%s, findings=%d",
            investigation.target_address,
            investigation.risk_level,
            len(investigation.findings),
        )
        return report

    def _build_metadata(self, inv: Investigation) -> dict[str, Any]:
        return {
            "investigation_id": inv.investigation_id,
            "target_address": inv.target_address,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "status": inv.status,
            "created_at": inv.created_at.isoformat(),
            "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
        }

    def _build_executive_summary(self, inv: Investigation) -> str:
        lines: list[str] = []
        lines.append(f"Investigation of address {inv.target_address}")
        lines.append(f"Risk Level: {inv.risk_level.value.upper()}")
        lines.append(f"Risk Score: {inv.risk_score:.2f}/1.00")
        lines.append(f"Total Findings: {len(inv.findings)}")
        lines.append(f"Funds Traced: {inv.total_funds_traced:.4f} ETH across {inv.trace_depth} hops")

        if inv.mixer_usage:
            lines.append("WARNING: Mixer/privacy tool usage detected")
        if inv.sanctions_hit:
            lines.append("CRITICAL: Sanctions list hit detected")

        critical = [f for f in inv.findings if f.severity == FindingSeverity.CRITICAL]
        if critical:
            lines.append(f"Critical findings: {len(critical)}")
            for f in critical:
                lines.append(f"  - {f.title}: {f.description}")

        return "\n".join(lines)

    def _build_risk_assessment(self, inv: Investigation) -> dict[str, Any]:
        severity_counts = {}
        for f in inv.findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "overall_risk_level": inv.risk_level.value,
            "risk_score": inv.risk_score,
            "mixer_usage": inv.mixer_usage,
            "sanctions_hit": inv.sanctions_hit,
            "finding_breakdown": severity_counts,
            "total_funds_traced": inv.total_funds_traced,
            "trace_depth": inv.trace_depth,
            "source_count": len(inv.fund_sources),
            "destination_count": len(inv.fund_destinations),
        }

    def _format_findings(self, findings: list[Finding]) -> list[dict[str, Any]]:
        return [
            {
                "id": f.id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity if isinstance(f.severity, str) else f.severity.value,
                "evidence": f.evidence,
                "related_addresses": f.related_addresses,
                "timestamp": f.timestamp.isoformat(),
            }
            for f in findings
        ]

    def _build_fund_flow_analysis(self, inv: Investigation) -> dict[str, Any]:
        if not inv.fund_flows:
            return {"flows": [], "summary": "No fund flows traced"}

        total_volume = sum(f.amount for f in inv.fund_flows)
        token_breakdown: dict[str, float] = {}
        for flow in inv.fund_flows:
            token_breakdown[flow.token] = token_breakdown.get(flow.token, 0) + flow.amount

        return {
            "total_flows": len(inv.fund_flows),
            "total_volume": total_volume,
            "token_breakdown": token_breakdown,
            "sources": inv.fund_sources[:20],
            "destinations": inv.fund_destinations[:20],
            "max_hops": max((f.hop_number for f in inv.fund_flows), default=0),
            "flows": [
                {
                    "from": f.from_addr,
                    "to": f.to_addr,
                    "amount": f.amount,
                    "token": f.token,
                    "hop": f.hop_number,
                    "tx_hash": f.tx_hash,
                }
                for f in inv.fund_flows[:100]
            ],
        }

    def _build_cluster_analysis(self, inv: Investigation) -> dict[str, Any]:
        return {
            "total_clusters": len(inv.cluster_groups),
            "clusters": [
                {
                    "cluster_id": c.cluster_id,
                    "size": c.size,
                    "confidence": c.confidence,
                    "addresses": c.addresses[:10],
                    "shared_characteristics": c.shared_characteristics,
                }
                for c in inv.cluster_groups
            ],
        }

    def _build_wallet_profiles(
        self,
        inv: Investigation,
        profiles: dict[str, WalletProfile],
    ) -> list[dict[str, Any]]:
        all_addrs = {inv.target_address} | set(inv.fund_sources) | set(inv.fund_destinations)
        result = []
        for addr in all_addrs:
            if addr in profiles:
                p = profiles[addr]
                result.append(p.fingerprint())
        return result

    def _build_evidence_chain(self, inv: Investigation) -> list[dict[str, Any]]:
        chain: list[dict[str, Any]] = []
        for i, finding in enumerate(inv.findings):
            chain.append({
                "step": i + 1,
                "finding_id": finding.id,
                "title": finding.title,
                "severity": finding.severity if isinstance(finding.severity, str) else finding.severity.value,
                "evidence": finding.evidence,
                "addresses_involved": finding.related_addresses,
            })
        return chain

    def _build_recommendations(self, inv: Investigation) -> list[str]:
        recs: list[str] = []

        if inv.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            recs.append("Escalate to compliance team for further review")

        if inv.mixer_usage:
            recs.append("Investigate mixer interaction history and counterparties")

        if inv.sanctions_hit:
            recs.append("Block address immediately and report to OFAC")

        if len(inv.fund_sources) > 50:
            recs.append("Investigate primary funding sources for potential exchange deposits")

        if not recs:
            recs.append("No immediate action required — continue monitoring")

        return recs

    def _build_visual_flow(self, inv: Investigation) -> str:
        """Build an ASCII visual representation of the fund flow."""
        if not inv.fund_flows:
            return "No fund flows to visualize"

        lines: list[str] = ["Fund Flow Diagram:", "=" * 60]

        flows_by_hop: dict[int, list[FundFlow]] = {}
        for flow in inv.fund_flows:
            flows_by_hop.setdefault(flow.hop_number, []).append(flow)

        for hop in sorted(flows_by_hop.keys()):
            prefix = "  " * hop
            for flow in flows_by_hop[hop]:
                src = flow.from_addr[:8] + "..."
                dst = flow.to_addr[:8] + "..."
                lines.append(f"{prefix}[{src}] --{flow.amount:.4f} {flow.token}--> [{dst}]")

        return "\n".join(lines)

    def to_json(self, report: dict[str, Any], indent: int = 2) -> str:
        """Serialize report to JSON string."""
        return json.dumps(report, indent=indent, default=str)

    def to_markdown(self, report: dict[str, Any]) -> str:
        """Convert report to Markdown format."""
        md: list[str] = []
        meta = report.get("meta", {})

        md.append(f"# Investigation Report: {meta.get('target_address', 'N/A')}")
        md.append(f"**ID:** {meta.get('investigation_id', 'N/A')}")
        md.append(f"**Generated:** {meta.get('generated_at', 'N/A')}")
        md.append("")

        risk = report.get("risk_assessment", {})
        md.append("## Risk Assessment")
        md.append(f"- **Risk Level:** {risk.get('overall_risk_level', 'N/A').upper()}")
        md.append(f"- **Risk Score:** {risk.get('risk_score', 0):.2f}/1.00")
        md.append(f"- **Mixer Usage:** {'Yes' if risk.get('mixer_usage') else 'No'}")
        md.append(f"- **Sanctions Hit:** {'Yes' if risk.get('sanctions_hit') else 'No'}")
        md.append("")

        md.append("## Executive Summary")
        md.append(report.get("executive_summary", ""))
        md.append("")

        md.append("## Findings")
        for f in report.get("findings", []):
            md.append(f"- **[{f.get('severity', 'info').upper()}]** {f.get('title', '')}")
            md.append(f"  {f.get('description', '')}")
        md.append("")

        md.append("## Recommendations")
        for rec in report.get("recommendations", []):
            md.append(f"- {rec}")

        return "\n".join(md)
