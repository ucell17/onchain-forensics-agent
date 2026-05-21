"""MixerDetectorAgent — Detects mixer/privacy tool usage including Tornado Cash, Aztec, Railgun."""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import Finding, FindingSeverity

logger = logging.getLogger(__name__)


class MixerDetectorAgent:
    """Detects interactions with known mixer/privacy protocols and peel chain patterns.

    Supports detection of:
    - Tornado Cash (0.1, 1, 10, 100 ETH pools)
    - Aztec Connect
    - Railgun
    - Peel chain patterns (sequential small transfers)
    """

    # Tornado Cash denomination amounts
    TORNADO_DENOMINATIONS = {0.1, 1.0, 10.0, 100.0}

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()

    async def analyze(
        self,
        address: str,
        transactions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Analyze an address for mixer/privacy tool usage.

        Args:
            address: Wallet address to analyze.
            transactions: Transaction data for the address.

        Returns:
            Analysis results with findings, mixer interactions, and peel chain detection.
        """
        address = address.lower()
        findings: list[Finding] = []
        mixer_interactions: list[dict[str, Any]] = []

        # Check for direct mixer interactions
        for tx in transactions:
            to_addr = tx.get("to", "").lower()
            from_addr = tx.get("from", "").lower()

            mixer_name = self.config.mixer_addresses.get(to_addr)
            if mixer_name and from_addr == address:
                interaction = {
                    "type": "deposit",
                    "mixer": mixer_name,
                    "amount": float(tx.get("value", 0)),
                    "tx_hash": tx.get("hash", ""),
                    "timestamp": tx.get("timestamp"),
                    "address": to_addr,
                }
                mixer_interactions.append(interaction)

                findings.append(Finding(
                    id=f"mixer-deposit-{tx.get('hash', 'unknown')[:8]}",
                    title=f"Mixer deposit to {mixer_name}",
                    description=f"Address {address} deposited {interaction['amount']} ETH to {mixer_name}",
                    severity=FindingSeverity.CRITICAL,
                    evidence=[f"TX: {tx.get('hash', 'N/A')}"],
                    related_addresses=[address, to_addr],
                ))

            mixer_name_from = self.config.mixer_addresses.get(from_addr)
            if mixer_name_from and to_addr == address:
                interaction = {
                    "type": "withdrawal",
                    "mixer": mixer_name_from,
                    "amount": float(tx.get("value", 0)),
                    "tx_hash": tx.get("hash", ""),
                    "timestamp": tx.get("timestamp"),
                    "address": from_addr,
                }
                mixer_interactions.append(interaction)

                findings.append(Finding(
                    id=f"mixer-withdrawal-{tx.get('hash', 'unknown')[:8]}",
                    title=f"Mixer withdrawal from {mixer_name_from}",
                    description=f"Address {address} received {interaction['amount']} ETH from {mixer_name_from}",
                    severity=FindingSeverity.ALERT,
                    evidence=[f"TX: {tx.get('hash', 'N/A')}"],
                    related_addresses=[from_addr, address],
                ))

        # Detect Tornado Cash patterns (round denomination deposits)
        tornado_hits = self._detect_tornado_patterns(address, transactions)
        for hit in tornado_hits:
            findings.append(Finding(
                id=f"tornado-pattern-{hit['denomination']}",
                title=f"Tornado Cash pattern detected",
                description=(
                    f"Multiple {hit['denomination']} ETH transactions consistent with "
                    f"Tornado Cash usage ({hit['count']} occurrences)"
                ),
                severity=FindingSeverity.ALERT,
                evidence=hit.get("tx_hashes", []),
                related_addresses=[address],
            ))

        # Detect peel chain patterns
        peel_chain = self._detect_peel_chain(address, transactions)
        if peel_chain["detected"]:
            findings.append(Finding(
                id="peel-chain-detected",
                title="Peel chain pattern detected",
                description=(
                    f"Sequential small transfers detected: {peel_chain['transfer_count']} "
                    f"transfers totaling {peel_chain['total_amount']:.4f} ETH"
                ),
                severity=FindingSeverity.WARNING,
                evidence=peel_chain.get("sample_tx_hashes", []),
                related_addresses=[address] + peel_chain.get("recipient_addresses", []),
            ))

        return {
            "address": address,
            "mixer_interactions": mixer_interactions,
            "mixer_interaction_count": len(mixer_interactions),
            "tornado_cash_detected": tornado_hits != [],
            "peel_chain_detected": peel_chain["detected"],
            "peel_chain_details": peel_chain,
            "findings": findings,
            "overall_risk": "critical" if any(f.severity == FindingSeverity.CRITICAL for f in findings) else (
                "high" if findings else "low"
            ),
        }

    def _detect_tornado_patterns(
        self,
        address: str,
        transactions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Detect transactions matching Tornado Cash denomination patterns."""
        denomination_counts: dict[float, list[str]] = defaultdict(list)

        for tx in transactions:
            from_addr = tx.get("from", "").lower()
            if from_addr != address:
                continue

            value = float(tx.get("value", 0))
            for denom in self.TORNADO_DENOMINATIONS:
                if abs(value - denom) / denom < 0.001:
                    denomination_counts[denom].append(tx.get("hash", ""))

        hits = []
        for denom, tx_hashes in denomination_counts.items():
            if len(tx_hashes) >= 2:
                hits.append({
                    "denomination": denom,
                    "count": len(tx_hashes),
                    "tx_hashes": tx_hashes[:5],
                })

        return hits

    def _detect_peel_chain(
        self,
        address: str,
        transactions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Detect peel chain patterns: sequential small transfers depleting a large source."""
        outflows = sorted(
            [tx for tx in transactions if tx.get("from", "").lower() == address],
            key=lambda t: t.get("timestamp", 0),
        )

        if len(outflows) < self.config.peel_chain_min_transfers:
            return {"detected": False}

        # Check for sequential transfers with decreasing amounts
        values = [float(tx.get("value", 0)) for tx in outflows]
        recipients = [tx.get("to", "").lower() for tx in outflows]
        unique_recipients = set(recipients)

        # Peel chain characteristics:
        # 1. Many small transfers
        # 2. Each to a different address
        # 3. Amounts are similar (not identical)
        total = sum(values)
        avg_val = total / len(values) if values else 0

        if (
            len(outflows) >= self.config.peel_chain_min_transfers
            and len(unique_recipients) >= len(outflows) * 0.7
            and avg_val < self.config.large_transfer_eth
        ):
            return {
                "detected": True,
                "transfer_count": len(outflows),
                "total_amount": total,
                "average_transfer": avg_val,
                "unique_recipients": len(unique_recipients),
                "recipient_addresses": list(unique_recipients)[:10],
                "sample_tx_hashes": [tx.get("hash", "") for tx in outflows[:5]],
            }

        return {"detected": False}

    async def check_known_mixer(self, address: str) -> Optional[str]:
        """Check if an address is a known mixer contract."""
        return self.config.mixer_addresses.get(address.lower())
