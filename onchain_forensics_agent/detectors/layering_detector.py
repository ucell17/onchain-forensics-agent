"""Detects money laundering layering patterns in transaction data."""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from ..core.models import FundFlow

logger = logging.getLogger(__name__)


@dataclass
class LayeringPattern:
    """A detected layering pattern."""

    pattern_type: str
    description: str
    confidence: float
    involved_addresses: list[str] = field(default_factory=list)
    involved_flows: list[dict[str, Any]] = field(default_factory=list)
    total_volume: float = 0.0
    hop_count: int = 0


class LayeringDetector:
    """Detects money laundering layering patterns.

    Patterns detected:
    - Rapid hops: Transfers through intermediate wallets within seconds
    - Amount splitting: Large amounts broken into smaller parts
    - Cross-chain movement: Assets bridged to other chains
    - Round-trip layering: Funds sent through a circuit back to origin
    """

    def __init__(
        self,
        rapid_threshold_seconds: int = 300,
        split_threshold: int = 3,
        min_layering_hops: int = 3,
    ) -> None:
        self.rapid_threshold_seconds = rapid_threshold_seconds
        self.split_threshold = split_threshold
        self.min_layering_hops = min_layering_hops

    def detect(self, flows: list[FundFlow]) -> list[LayeringPattern]:
        """Run all layering detection methods on a set of fund flows.

        Args:
            flows: List of FundFlow objects to analyze.

        Returns:
            List of detected LayeringPatterns.
        """
        patterns: list[LayeringPattern] = []

        rapid = self._detect_rapid_hops(flows)
        patterns.extend(rapid)

        splitting = self._detect_amount_splitting(flows)
        patterns.extend(splitting)

        round_trip = self._detect_round_trips(flows)
        patterns.extend(round_trip)

        cross_chain = self._detect_cross_chain(flows)
        patterns.extend(cross_chain)

        logger.info("Layering detection found %d patterns in %d flows", len(patterns), len(flows))
        return patterns

    def _detect_rapid_hops(self, flows: list[FundFlow]) -> list[LayeringPattern]:
        """Detect rapid sequential transfers through intermediate wallets."""
        patterns: list[LayeringPattern] = []
        sorted_flows = sorted(flows, key=lambda f: f.timestamp)

        chains: list[list[FundFlow]] = []
        current_chain: list[FundFlow] = [sorted_flows[0]] if sorted_flows else []

        for i in range(1, len(sorted_flows)):
            prev = sorted_flows[i - 1]
            curr = sorted_flows[i]

            time_diff = (curr.timestamp - prev.timestamp).total_seconds()
            connected = prev.to_addr == curr.from_addr

            if connected and time_diff <= self.rapid_threshold_seconds:
                current_chain.append(curr)
            else:
                if len(current_chain) >= self.min_layering_hops:
                    chains.append(current_chain)
                current_chain = [curr]

        if len(current_chain) >= self.min_layering_hops:
            chains.append(current_chain)

        for chain in chains:
            addrs = [chain[0].from_addr]
            for f in chain:
                addrs.append(f.to_addr)

            patterns.append(LayeringPattern(
                pattern_type="rapid_hops",
                description=f"Rapid transfer chain: {len(chain)} hops within {self.rapid_threshold_seconds}s",
                confidence=min(0.5 + len(chain) * 0.1, 0.95),
                involved_addresses=addrs,
                involved_flows=[
                    {"from": f.from_addr, "to": f.to_addr, "amount": f.amount, "hop": f.hop_number}
                    for f in chain
                ],
                total_volume=sum(f.amount for f in chain),
                hop_count=len(chain),
            ))

        return patterns

    def _detect_amount_splitting(self, flows: list[FundFlow]) -> list[LayeringPattern]:
        """Detect amount splitting patterns: one source sending to multiple destinations."""
        patterns: list[LayeringPattern] = []

        # Group outgoing flows by source address
        outflows: dict[str, list[FundFlow]] = defaultdict(list)
        for flow in flows:
            outflows[flow.from_addr].append(flow)

        for source, out in outflows.items():
            # Group by similar timestamps (within 60 seconds)
            time_groups: list[list[FundFlow]] = []
            sorted_out = sorted(out, key=lambda f: f.timestamp)

            current_group: list[FundFlow] = [sorted_out[0]] if sorted_out else []
            for i in range(1, len(sorted_out)):
                diff = (sorted_out[i].timestamp - sorted_out[i - 1].timestamp).total_seconds()
                if diff <= 60:
                    current_group.append(sorted_out[i])
                else:
                    if len(current_group) >= self.split_threshold:
                        time_groups.append(current_group)
                    current_group = [sorted_out[i]]
            if len(current_group) >= self.split_threshold:
                time_groups.append(current_group)

            for group in time_groups:
                destinations = [f.to_addr for f in group]
                total = sum(f.amount for f in group)

                # Check if amounts are similar (structured splitting)
                if len(set(round(f.amount, 4) for f in group)) == 1 or (
                    total > 0 and max(f.amount for f in group) / min(f.amount for f in group) < 1.5
                ):
                    patterns.append(LayeringPattern(
                        pattern_type="amount_splitting",
                        description=f"Amount splitting: {total:.4f} ETH split into {len(group)} transfers",
                        confidence=0.6,
                        involved_addresses=[source] + destinations,
                        involved_flows=[
                            {"from": f.from_addr, "to": f.to_addr, "amount": f.amount}
                            for f in group
                        ],
                        total_volume=total,
                    ))

        return patterns

    def _detect_round_trips(self, flows: list[FundFlow]) -> list[LayeringPattern]:
        """Detect round-trip patterns where funds return to the origin."""
        patterns: list[LayeringPattern] = []

        # Build adjacency list
        graph: dict[str, list[tuple[str, float]]] = defaultdict(list)
        for flow in flows:
            graph[flow.from_addr].append((flow.to_addr, flow.amount))

        visited_paths: set[str] = set()

        for start in graph:
            # BFS for cycles
            queue: list[tuple[str, list[str]]] = [(start, [start])]
            while queue:
                current, path = queue.pop(0)
                if len(path) > self.min_layering_hops + 2:
                    continue

                for neighbor, _ in graph.get(current, []):
                    if neighbor == start and len(path) >= self.min_layering_hops:
                        path_key = "->".join(path + [start])
                        if path_key not in visited_paths:
                            visited_paths.add(path_key)
                            patterns.append(LayeringPattern(
                                pattern_type="round_trip",
                                description=f"Round-trip through {len(path)} addresses back to origin",
                                confidence=0.7,
                                involved_addresses=path,
                                hop_count=len(path) - 1,
                            ))
                    elif neighbor not in path:
                        queue.append((neighbor, path + [neighbor]))

        return patterns

    def _detect_cross_chain(self, flows: list[FundFlow]) -> list[LayeringPattern]:
        """Detect cross-chain movement patterns (bridge usage)."""
        patterns: list[LayeringPattern] = []
        chains_seen: dict[str, set[str]] = defaultdict(set)

        for flow in flows:
            chains_seen[flow.from_addr].add(flow.chain)
            chains_seen[flow.to_addr].add(flow.chain)

        multi_chain_addrs = {addr: chains for addr, chains in chains_seen.items() if len(chains) > 1}
        if multi_chain_addrs:
            patterns.append(LayeringPattern(
                pattern_type="cross_chain",
                description=f"Cross-chain activity detected: {len(multi_chain_addrs)} addresses active on multiple chains",
                confidence=0.5,
                involved_addresses=list(multi_chain_addrs.keys()),
            ))

        return patterns
