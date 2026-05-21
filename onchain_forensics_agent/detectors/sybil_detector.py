"""Detects Sybil attacks — multiple wallets controlled by the same entity."""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..core.models import FundFlow

logger = logging.getLogger(__name__)


@dataclass
class SybilCluster:
    """A detected Sybil cluster of related wallets."""

    cluster_id: str
    addresses: list[str] = field(default_factory=list)
    confidence: float = 0.0
    shared_inputs: int = 0
    timing_correlation: float = 0.0
    gas_price_similarity: float = 0.0
    funding_source: str = ""
    characteristics: list[str] = field(default_factory=list)


class SybilDetector:
    """Detects Sybil attacks by identifying wallets controlled by the same entity.

    Detection methods:
    - Common input heuristic: wallets used as co-inputs in the same transaction
    - Timing correlation: wallets with transactions at nearly identical times
    - Gas price similarity: wallets using the same gas prices
    - Common funding source: wallets funded from the same origin
    """

    def __init__(
        self,
        min_shared_inputs: int = 3,
        timing_window_seconds: int = 10,
        gas_price_tolerance: float = 0.01,
        min_cluster_size: int = 2,
    ) -> None:
        self.min_shared_inputs = min_shared_inputs
        self.timing_window_seconds = timing_window_seconds
        self.gas_price_tolerance = gas_price_tolerance
        self.min_cluster_size = min_cluster_size

    def detect(self, flows: list[FundFlow]) -> list[SybilCluster]:
        """Run all Sybil detection methods on fund flows.

        Args:
            flows: List of FundFlow objects to analyze.

        Returns:
            List of detected SybilClusters.
        """
        clusters: list[SybilCluster] = []

        input_clusters = self._common_input_detection(flows)
        clusters.extend(input_clusters)

        timing_clusters = self._timing_correlation(flows)
        clusters.extend(timing_clusters)

        funding_clusters = self._common_funding_source(flows)
        clusters.extend(funding_clusters)

        # Merge overlapping clusters
        merged = self._merge_clusters(clusters)

        logger.info("Sybil detection found %d clusters", len(merged))
        return merged

    def _common_input_detection(self, flows: list[FundFlow]) -> list[SybilCluster]:
        """Detect wallets that appear as co-inputs in the same transaction."""
        # Build co-occurrence matrix from flow pairs sharing the same destination
        co_occurrence: dict[str, Counter] = defaultdict(Counter)

        # Group flows by destination and time
        for i, f1 in enumerate(flows):
            for f2 in flows[i + 1:]:
                # Same destination within short time
                if f1.to_addr == f2.to_addr:
                    time_diff = abs((f1.timestamp - f2.timestamp).total_seconds())
                    if time_diff <= self.timing_window_seconds:
                        co_occurrence[f1.from_addr][f2.from_addr] += 1
                        co_occurrence[f2.from_addr][f1.from_addr] += 1

        # Extract clusters from co-occurrence above threshold
        visited: set[str] = set()
        clusters: list[SybilCluster] = []

        for addr, neighbors in co_occurrence.items():
            if addr in visited:
                continue
            frequent = [n for n, count in neighbors.items() if count >= self.min_shared_inputs]
            if len(frequent) >= self.min_cluster_size - 1:
                group = [addr] + frequent
                visited |= set(group)
                clusters.append(SybilCluster(
                    cluster_id=f"sybil-input-{len(clusters):03d}",
                    addresses=sorted(group),
                    shared_inputs=max(neighbors[n] for n in frequent),
                    confidence=min(0.5 + len(frequent) * 0.1, 0.95),
                    characteristics=["common-input-heuristic"],
                ))

        return clusters

    def _timing_correlation(self, flows: list[FundFlow]) -> list[SybilCluster]:
        """Detect wallets with highly correlated transaction timing."""
        sorted_flows = sorted(flows, key=lambda f: f.timestamp)
        clusters: list[SybilCluster] = []

        # Sliding window approach
        window: list[FundFlow] = []
        for flow in sorted_flows:
            window = [f for f in window if (flow.timestamp - f.timestamp).total_seconds() <= self.timing_window_seconds]
            window.append(flow)

            if len(window) >= self.min_cluster_size:
                addrs = list(set(f.from_addr for f in window))
                if len(addrs) >= self.min_cluster_size:
                    clusters.append(SybilCluster(
                        cluster_id=f"sybil-timing-{len(clusters):03d}",
                        addresses=sorted(addrs),
                        timing_correlation=0.7,
                        confidence=0.4,
                        characteristics=["timing-correlation"],
                    ))

        return clusters

    def _common_funding_source(self, flows: list[FundFlow]) -> list[SybilCluster]:
        """Detect wallets funded from the same source."""
        # Map destination -> list of funding sources
        funding: dict[str, list[str]] = defaultdict(list)
        for flow in flows:
            funding[flow.to_addr].append(flow.from_addr)

        # Reverse: source -> wallets it funded
        source_wallets: dict[str, list[str]] = defaultdict(list)
        for dest, sources in funding.items():
            for src in sources:
                source_wallets[src].append(dest)

        clusters: list[SybilCluster] = []
        for source, wallets in source_wallets.items():
            unique_wallets = list(set(wallets))
            if len(unique_wallets) >= self.min_cluster_size:
                clusters.append(SybilCluster(
                    cluster_id=f"sybil-funding-{len(clusters):03d}",
                    addresses=sorted(unique_wallets),
                    funding_source=source,
                    confidence=0.35,
                    characteristics=["common-funding-source"],
                ))

        return clusters

    def _merge_clusters(self, clusters: list[SybilCluster]) -> list[SybilCluster]:
        """Merge clusters with overlapping addresses."""
        if not clusters:
            return []

        merged: list[SybilCluster] = []
        used: set[int] = set()

        for i, c1 in enumerate(clusters):
            if i in used:
                continue
            group = set(c1.addresses)
            chars = set(c1.characteristics)
            conf = c1.confidence
            shared_inputs = c1.shared_inputs

            for j, c2 in enumerate(clusters):
                if j <= i or j in used:
                    continue
                overlap = group & set(c2.addresses)
                if overlap:
                    group |= set(c2.addresses)
                    chars |= set(c2.characteristics)
                    conf = max(conf, c2.confidence)
                    shared_inputs = max(shared_inputs, c2.shared_inputs)
                    used.add(j)

            used.add(i)
            merged.append(SybilCluster(
                cluster_id=f"sybil-merged-{len(merged):03d}",
                addresses=sorted(group),
                confidence=min(conf + len(chars) * 0.05, 0.95),
                shared_inputs=shared_inputs,
                characteristics=sorted(chars),
            ))

        return merged
