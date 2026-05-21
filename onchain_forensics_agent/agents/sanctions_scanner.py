"""SanctionsScannerAgent — Checks addresses against OFAC SDN list and known bad actors."""

from __future__ import annotations

import logging
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import Finding, FindingSeverity

logger = logging.getLogger(__name__)


class SanctionsScannerAgent:
    """Scans addresses against sanctions lists, known scam addresses, and hack-related addresses.

    Data sources:
    - OFAC SDN (Specially Designated Nationals) list
    - Known scam/phishing addresses
    - Hack/exploit-related addresses
    - Ransomware-associated addresses
    """

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()
        self._risk_cache: dict[str, float] = {}

    async def scan_address(self, address: str) -> dict[str, Any]:
        """Scan a single address against all known lists.

        Args:
            address: The address to scan.

        Returns:
            Scan results with sanctions hits, risk scores, and findings.
        """
        address = address.lower()
        findings: list[Finding] = []
        sanctions_hits: list[dict[str, str]] = []

        # OFAC SDN check
        if address in self.config.sanctioned_addresses:
            sanctions_hits.append({
                "list": "OFAC SDN",
                "address": address,
                "severity": "critical",
            })
            findings.append(Finding(
                id=f"sanctions-ofac-{address[:10]}",
                title="OFAC Sanctioned Address",
                description=f"Address {address} is on the OFAC SDN list",
                severity=FindingSeverity.CRITICAL,
                evidence=["OFAC SDN List match"],
                related_addresses=[address],
            ))

        # Known scam check
        if address in self.config.scam_addresses:
            sanctions_hits.append({
                "list": "Known Scam",
                "address": address,
                "severity": "high",
            })
            findings.append(Finding(
                id=f"sanctions-scam-{address[:10]}",
                title="Known Scam Address",
                description=f"Address {address} is flagged as a known scam address",
                severity=FindingSeverity.ALERT,
                evidence=["Scam address database match"],
                related_addresses=[address],
            ))

        # Hack-related address check
        if address in self.config.hack_addresses:
            sanctions_hits.append({
                "list": "Hack/Exploit",
                "address": address,
                "severity": "high",
            })
            findings.append(Finding(
                id=f"sanctions-hack-{address[:10]}",
                title="Hack/Exploit Related Address",
                description=f"Address {address} is associated with a known hack or exploit",
                severity=FindingSeverity.ALERT,
                evidence=["Hack address database match"],
                related_addresses=[address],
            ))

        risk_score = self._calculate_risk(sanctions_hits)

        return {
            "address": address,
            "sanctioned": bool(sanctions_hits),
            "sanctions_hits": sanctions_hits,
            "findings": findings,
            "risk_score": risk_score,
            "lists_checked": ["OFAC SDN", "Known Scams", "Hack/Exploit"],
        }

    async def scan_addresses(self, addresses: list[str]) -> dict[str, Any]:
        """Scan multiple addresses against all known lists."""
        results: list[dict[str, Any]] = []
        all_findings: list[Finding] = []
        flagged_count = 0

        for addr in addresses:
            result = await self.scan_address(addr)
            results.append(result)
            all_findings.extend(result["findings"])
            if result["sanctioned"]:
                flagged_count += 1

        return {
            "total_scanned": len(addresses),
            "flagged": flagged_count,
            "clean": len(addresses) - flagged_count,
            "results": results,
            "findings": all_findings,
        }

    async def trace_sanctions_proximity(
        self,
        address: str,
        transactions: list[dict[str, Any]],
        max_hops: int = 3,
    ) -> dict[str, Any]:
        """Check how many hops away an address is from sanctioned entities.

        Args:
            address: Starting address.
            transactions: Transaction data for path analysis.
            max_hops: Maximum hops to check.

        Returns:
            Proximity results with minimum distance to sanctioned addresses.
        """
        address = address.lower()
        min_distance = -1
        path: list[str] = []

        # BFS to find shortest path to any sanctioned address
        visited: set[str] = {address}
        queue: list[tuple[str, int, list[str]]] = [(address, 0, [address])]

        while queue:
            current, depth, current_path = queue.pop(0)

            if depth > max_hops:
                continue

            if current in self.config.sanctioned_addresses and current != address:
                if min_distance == -1 or depth < min_distance:
                    min_distance = depth
                    path = current_path
                continue

            # Find connected addresses
            for tx in transactions:
                from_addr = tx.get("from", "").lower()
                to_addr = tx.get("to", "").lower()

                neighbor = None
                if from_addr == current:
                    neighbor = to_addr
                elif to_addr == current:
                    neighbor = from_addr

                if neighbor and neighbor not in visited and depth + 1 <= max_hops:
                    visited.add(neighbor)
                    queue.append((neighbor, depth + 1, current_path + [neighbor]))

        return {
            "address": address,
            "min_hops_to_sanctions": min_distance,
            "sanctions_proximity_risk": max(0, 1.0 - (min_distance / max_hops)) if min_distance >= 0 else 0.0,
            "path": path,
            "direct_sanctions_hit": address in self.config.sanctioned_addresses,
        }

    def _calculate_risk(self, sanctions_hits: list[dict[str, str]]) -> float:
        """Calculate risk score from sanctions hits."""
        if not sanctions_hits:
            return 0.0
        severity_scores = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2}
        return max(severity_scores.get(h.get("severity", "low"), 0.2) for h in sanctions_hits)

    def add_sanctioned_address(self, address: str) -> None:
        """Add a new address to the sanctions list."""
        self.config.sanctioned_addresses.add(address.lower())

    def add_scam_address(self, address: str) -> None:
        """Add a new address to the scam list."""
        self.config.scam_addresses.add(address.lower())
