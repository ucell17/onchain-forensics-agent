"""ClusterAnalyzerAgent — Clusters related wallets using behavioral analysis."""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import ClusterGroup, WalletProfile

logger = logging.getLogger(__name__)


class ClusterAnalyzerAgent:
    """Clusters related wallets using on-chain behavioral signals.

    Clustering techniques:
    - Common input heuristic (addresses used as inputs to the same tx)
    - Timing correlation (transactions at similar times)
    - Gas price fingerprinting
    - Funding source analysis
    """

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()

    async def analyze_clusters(
        self,
        transactions: list[dict[str, Any]],
        known_profiles: Optional[dict[str, WalletProfile]] = None,
    ) -> list[ClusterGroup]:
        """Analyze transactions and identify wallet clusters.

        Args:
            transactions: Raw transaction data to analyze.
            known_profiles: Pre-built wallet profiles for enrichment.

        Returns:
            List of identified ClusterGroups.
        """
        clusters: list[ClusterGroup] = []

        # Technique 1: Common input clustering
        common_input_clusters = self._common_input_clustering(transactions)
        clusters.extend(common_input_clusters)

        # Technique 2: Timing correlation clustering
        timing_clusters = self._timing_clustering(transactions)
        clusters.extend(timing_clusters)

        # Technique 3: Gas price fingerprinting
        gas_clusters = self._gas_price_clustering(transactions)
        clusters.extend(gas_clusters)

        # Technique 4: Funding source analysis
        funding_clusters = self._funding_source_clustering(transactions)
        clusters.extend(funding_clusters)

        # Merge overlapping clusters
        merged = self._merge_clusters(clusters)

        logger.info("Identified %d wallet clusters from %d transactions", len(merged), len(transactions))
        return merged

    def _common_input_clustering(self, transactions: list[dict[str, Any]]) -> list[ClusterGroup]:
        """Cluster wallets that appear as co-inputs in the same transaction."""
        # Map tx_hash -> set of input addresses
        tx_inputs: dict[str, set[str]] = defaultdict(set)
        for tx in transactions:
            tx_hash = tx.get("hash", "")
            from_addr = tx.get("from", "").lower()
            if tx_hash and from_addr:
                tx_inputs[tx_hash].add(from_addr)

        # Build co-occurrence graph
        co_occurrence: dict[str, Counter] = defaultdict(Counter)
        for addrs in tx_inputs.values():
            addr_list = sorted(addrs)
            for i, a1 in enumerate(addr_list):
                for a2 in addr_list[i + 1:]:
                    co_occurrence[a1][a2] += 1
                    co_occurrence[a2][a1] += 1

        # Find clusters from co-occurrence above threshold
        visited: set[str] = set()
        clusters: list[ClusterGroup] = []

        for addr, neighbors in co_occurrence.items():
            if addr in visited:
                continue
            frequent = [n for n, count in neighbors.items() if count >= self.config.sybil_min_shared_inputs]
            if not frequent:
                continue

            group = {addr} | set(frequent)
            visited |= group

            clusters.append(ClusterGroup(
                cluster_id=f"ci-{len(clusters):03d}",
                addresses=sorted(group),
                confidence=min(len(frequent) * 0.2, 0.95),
                shared_characteristics=["common-input-heuristic"],
            ))

        return clusters

    def _timing_clustering(self, transactions: list[dict[str, Any]], window_seconds: int = 60) -> list[ClusterGroup]:
        """Cluster wallets with transactions in the same time window."""
        sorted_txns = sorted(transactions, key=lambda t: t.get("timestamp", 0))
        clusters: list[ClusterGroup] = []
        window: list[dict[str, Any]] = []

        for tx in sorted_txns:
            ts = tx.get("timestamp", 0)
            window = [t for t in window if ts - t.get("timestamp", 0) <= window_seconds]
            window.append(tx)

            if len(window) >= 3:
                addresses = set()
                for t in window:
                    addresses.add(t.get("from", "").lower())
                if len(addresses) >= 3:
                    clusters.append(ClusterGroup(
                        cluster_id=f"tc-{len(clusters):03d}",
                        addresses=sorted(addresses),
                        confidence=0.4,
                        shared_characteristics=["timing-correlation"],
                    ))

        return clusters

    def _gas_price_clustering(self, transactions: list[dict[str, Any]], tolerance: float = 0.05) -> list[ClusterGroup]:
        """Cluster wallets using similar gas prices (within tolerance %)."""
        addr_gas: dict[str, list[float]] = defaultdict(list)
        for tx in transactions:
            addr = tx.get("from", "").lower()
            gp = tx.get("gas_price")
            if addr and gp is not None:
                addr_gas[addr].append(float(gp))

        # Calculate median gas price per address
        addr_medians: dict[str, float] = {}
        for addr, prices in addr_gas.items():
            if len(prices) >= 3:
                sorted_p = sorted(prices)
                addr_medians[addr] = sorted_p[len(sorted_p) // 2]

        # Group by similar median gas
        addrs_by_gas: dict[int, list[str]] = defaultdict(list)
        for addr, median in addr_medians.items():
            bucket = int(median / (median * tolerance + 1e-9)) if median > 0 else 0
            addrs_by_gas[bucket].append(addr)

        clusters: list[ClusterGroup] = []
        for _, addrs in addrs_by_gas.items():
            if len(addrs) >= 2:
                clusters.append(ClusterGroup(
                    cluster_id=f"gp-{len(clusters):03d}",
                    addresses=sorted(addrs),
                    confidence=0.3,
                    shared_characteristics=["gas-price-fingerprint"],
                ))

        return clusters

    def _funding_source_clustering(self, transactions: list[dict[str, Any]]) -> list[ClusterGroup]:
        """Cluster wallets funded by the same source."""
        # Map receiver -> set of funders
        funding: dict[str, set[str]] = defaultdict(set)
        for tx in transactions:
            from_addr = tx.get("from", "").lower()
            to_addr = tx.get("to", "").lower()
            value = float(tx.get("value", 0))
            if from_addr and to_addr and value > 0:
                funding[to_addr].add(from_addr)

        # Group wallets funded by the same source
        funder_wallets: dict[str, list[str]] = defaultdict(list)
        for receiver, funders in funding.items():
            for funder in funders:
                funder_wallets[funder].append(receiver)

        clusters: list[ClusterGroup] = []
        for funder, wallets in funder_wallets.items():
            if len(wallets) >= 2:
                clusters.append(ClusterGroup(
                    cluster_id=f"fs-{len(clusters):03d}",
                    addresses=sorted(set(wallets)),
                    confidence=0.35,
                    shared_characteristics=[f"common-funder-{funder[:10]}"],
                ))

        return clusters

    def _merge_clusters(self, clusters: list[ClusterGroup]) -> list[ClusterGroup]:
        """Merge clusters with overlapping addresses."""
        if not clusters:
            return []

        merged: list[ClusterGroup] = []
        used: set[int] = set()

        for i, c1 in enumerate(clusters):
            if i in used:
                continue
            group = set(c1.addresses)
            chars = set(c1.shared_characteristics)
            conf = c1.confidence

            for j, c2 in enumerate(clusters):
                if j <= i or j in used:
                    continue
                if group & set(c2.addresses):
                    group |= set(c2.addresses)
                    chars |= set(c2.shared_characteristics)
                    conf = max(conf, c2.confidence)
                    used.add(j)

            used.add(i)
            merged.append(ClusterGroup(
                cluster_id=f"merged-{len(merged):03d}",
                addresses=sorted(group),
                confidence=min(conf + 0.1 * len(chars), 0.95),
                shared_characteristics=sorted(chars),
            ))

        return merged
