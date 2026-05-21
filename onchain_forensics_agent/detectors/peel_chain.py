"""Detects peel chain patterns in transaction data."""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..core.models import FundFlow

logger = logging.getLogger(__name__)


@dataclass
class PeelChainResult:
    """Result of peel chain detection."""

    detected: bool
    source_address: str = ""
    chain_length: int = 0
    total_amount: float = 0.0
    remaining_amount: float = 0.0
    unique_recipients: int = 0
    average_transfer: float = 0.0
    recipient_addresses: list[str] = field(default_factory=list)
    flow_addresses: list[str] = field(default_factory=list)
    confidence: float = 0.0


class PeelChainDetector:
    """Detects peel chain patterns used for money laundering.

    A peel chain is a series of sequential transactions where a large amount
    is gradually "peeled off" in small amounts to multiple destinations,
    with the remainder moving to the next address in the chain.

    Characteristics:
    - Sequential transfers from a single source
    - Each transfer peels off a small amount
    - Remainder moves to next address
    - Recipients are unique addresses
    """

    def __init__(
        self,
        min_chain_length: int = 5,
        max_peel_ratio: float = 0.5,
        min_unique_ratio: float = 0.7,
    ) -> None:
        self.min_chain_length = min_chain_length
        self.max_peel_ratio = max_peel_ratio
        self.min_unique_ratio = min_unique_ratio

    def detect(self, flows: list[FundFlow]) -> PeelChainResult:
        """Detect peel chain patterns in fund flows.

        Args:
            flows: List of FundFlow objects to analyze.

        Returns:
            PeelChainResult with detection details.
        """
        if not flows:
            return PeelChainResult(detected=False)

        # Group by source address
        by_source: dict[str, list[FundFlow]] = defaultdict(list)
        for flow in flows:
            by_source[flow.from_addr].append(flow)

        best_result = PeelChainResult(detected=False)

        for source, source_flows in by_source.items():
            result = self._analyze_source(source, source_flows)
            if result.detected and result.chain_length > best_result.chain_length:
                best_result = result

        return best_result

    def _analyze_source(self, source: str, flows: list[FundFlow]) -> PeelChainResult:
        """Analyze flows from a single source for peel chain patterns."""
        sorted_flows = sorted(flows, key=lambda f: f.timestamp)

        if len(sorted_flows) < self.min_chain_length:
            return PeelChainResult(detected=False, source_address=source)

        # Check for peel chain: sequential transfers peeling off small amounts
        recipients = [f.to_addr for f in sorted_flows]
        unique_recipients = set(recipients)
        amounts = [f.amount for f in sorted_flows]
        total_amount = sum(amounts)
        avg_amount = total_amount / len(amounts)

        # Peel chain indicators
        # 1. Most recipients are unique
        unique_ratio = len(unique_recipients) / len(recipients) if recipients else 0

        # 2. Amounts are relatively small compared to total
        max_amount = max(amounts) if amounts else 0
        total_source = total_amount + max_amount  # Approximate original amount
        peel_ratio = max_amount / total_source if total_source > 0 else 0

        # 3. Check if amounts are decreasing (peel-off pattern)
        decreasing_count = sum(
            1 for i in range(1, len(amounts)) if amounts[i] <= amounts[i - 1] * 1.1
        )
        decreasing_ratio = decreasing_count / (len(amounts) - 1) if len(amounts) > 1 else 0

        is_peel_chain = (
            unique_ratio >= self.min_unique_ratio
            and len(sorted_flows) >= self.min_chain_length
            and (decreasing_ratio > 0.5 or peel_ratio < self.max_peel_ratio)
        )

        confidence = 0.0
        if is_peel_chain:
            confidence = 0.5
            confidence += min(unique_ratio * 0.2, 0.2)
            confidence += min(decreasing_ratio * 0.2, 0.2)
            confidence += (1 - peel_ratio) * 0.1

        return PeelChainResult(
            detected=is_peel_chain,
            source_address=source,
            chain_length=len(sorted_flows),
            total_amount=total_amount,
            unique_recipients=len(unique_recipients),
            average_transfer=avg_amount,
            recipient_addresses=list(unique_recipients)[:20],
            flow_addresses=[source] + recipients,
            confidence=min(confidence, 0.95),
        )

    def detect_from_transactions(self, transactions: list[dict[str, Any]]) -> PeelChainResult:
        """Detect peel chains from raw transaction data.

        Args:
            transactions: Raw transaction dictionaries.

        Returns:
            PeelChainResult with detection details.
        """
        flows: list[FundFlow] = []
        for i, tx in enumerate(transactions):
            flows.append(FundFlow(
                from_addr=tx.get("from", ""),
                to_addr=tx.get("to", ""),
                amount=float(tx.get("value", 0)),
                token=tx.get("token", "ETH"),
                tx_hash=tx.get("hash", f"0x{i:064x}"),
                hop_number=i,
            ))
        return self.detect(flows)
