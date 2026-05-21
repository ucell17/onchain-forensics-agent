"""Investigation dashboard for monitoring active investigations."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from ..core.models import Investigation, RiskLevel

logger = logging.getLogger(__name__)


class InvestigationDashboard:
    """Real-time investigation monitoring dashboard.

    Tracks active investigations, displays status updates,
    and provides summary statistics.
    """

    def __init__(self) -> None:
        self._investigations: dict[str, Investigation] = {}
        self._alerts: list[dict[str, Any]] = []

    def add_investigation(self, investigation: Investigation) -> None:
        """Add an investigation to the dashboard."""
        self._investigations[investigation.investigation_id] = investigation
        logger.info("Dashboard: Added investigation %s", investigation.investigation_id)

    def update_investigation(self, investigation: Investigation) -> None:
        """Update an existing investigation."""
        self._investigations[investigation.investigation_id] = investigation

        if investigation.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            self._alerts.append({
                "investigation_id": investigation.investigation_id,
                "address": investigation.target_address,
                "risk_level": investigation.risk_level.value,
                "finding_count": len(investigation.findings),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

    def get_summary(self) -> dict[str, Any]:
        """Get dashboard summary statistics."""
        investigations = list(self._investigations.values())

        risk_counts = {}
        for inv in investigations:
            rl = inv.risk_level.value
            risk_counts[rl] = risk_counts.get(rl, 0) + 1

        total_findings = sum(len(inv.findings) for inv in investigations)
        critical_count = sum(1 for inv in investigations if inv.risk_level == RiskLevel.CRITICAL)

        return {
            "total_investigations": len(investigations),
            "active_investigations": sum(1 for inv in investigations if inv.status != "completed"),
            "completed_investigations": sum(1 for inv in investigations if inv.status == "completed"),
            "risk_distribution": risk_counts,
            "total_findings": total_findings,
            "critical_investigations": critical_count,
            "recent_alerts": self._alerts[-10:],
        }

    def get_investigation(self, investigation_id: str) -> Optional[Investigation]:
        """Get a specific investigation by ID."""
        return self._investigations.get(investigation_id)

    def get_high_risk_investigations(self) -> list[Investigation]:
        """Get all high-risk and critical investigations."""
        return [
            inv for inv in self._investigations.values()
            if inv.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        ]

    def render_ascii_dashboard(self) -> str:
        """Render a text-based dashboard view."""
        summary = self.get_summary()
        lines: list[str] = []

        lines.append("=" * 70)
        lines.append("  ON-CHAIN FORENSICS DASHBOARD")
        lines.append("=" * 70)
        lines.append("")
        lines.append(f"  Total Investigations: {summary['total_investigations']}")
        lines.append(f"  Active: {summary['active_investigations']}  |  Completed: {summary['completed_investigations']}")
        lines.append(f"  Total Findings: {summary['total_findings']}")
        lines.append(f"  Critical: {summary['critical_investigations']}")
        lines.append("")

        if summary["risk_distribution"]:
            lines.append("  Risk Distribution:")
            for level, count in sorted(summary["risk_distribution"].items()):
                bar = "█" * count
                lines.append(f"    {level:10s} | {bar} ({count})")
            lines.append("")

        if summary["recent_alerts"]:
            lines.append("  Recent Alerts:")
            for alert in summary["recent_alerts"][-5:]:
                lines.append(f"    [{alert['risk_level'].upper()}] {alert['address'][:16]}... ({alert['finding_count']} findings)")
            lines.append("")

        lines.append("=" * 70)
        return "\n".join(lines)

    def get_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        """Get recent alerts."""
        return self._alerts[-limit:]
