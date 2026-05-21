"""FundTracerAgent — Traces fund flows across multiple hops and detects layering."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import FundFlow, RiskLevel

logger = logging.getLogger(__name__)


class FundTracerAgent:
    """Traces fund flows across multiple hops, identifies sources and destinations,
    and detects layering and structuring patterns."""

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()
        self._visited: set[str] = set()
        self._flows: list[FundFlow] = []
        self._sources: set[str] = set()
        self._destinations: set[str] = set()

    async def trace_funds(
        self,
        start_address: str,
        transactions: Optional[list[dict[str, Any]]] = None,
        max_depth: Optional[int] = None,
    ) -> dict[str, Any]:
        """Trace funds from a starting address across multiple hops.

        Args:
            start_address: The address to start tracing from.
            transactions: Pre-fetched transaction data.
            max_depth: Maximum number of hops to trace.

        Returns:
            Dict with flows, sources, destinations, and layering indicators.
        """
        self._visited.clear()
        self._flows.clear()
        self._sources.clear()
        self._destinations.clear()

        depth = max_depth or self.config.max_trace_depth
        txns_by_addr = self._index_transactions(transactions or [])

        await self._trace_recursive(start_address.lower(), txns_by_addr, depth, 0)

        layering_detected = self._detect_layering()

        return {
            "start_address": start_address.lower(),
            "flows": self._flows,
            "sources": list(self._sources),
            "destinations": list(self._destinations),
            "total_flows": len(self._flows),
            "max_hops": max((f.hop_number for f in self._flows), default=0),
            "layering_detected": layering_detected,
            "total_volume": sum(f.amount for f in self._flows),
        }

    def _index_transactions(self, transactions: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        """Index transactions by sender address for efficient lookup."""
        index: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for tx in transactions:
            from_addr = tx.get("from", "").lower()
            if from_addr:
                index[from_addr].append(tx)
        return index

    async def _trace_recursive(
        self,
        address: str,
        txns_by_addr: dict[str, list[dict[str, Any]]],
        max_depth: int,
        current_hop: int,
    ) -> None:
        """Recursively trace funds through the transaction graph."""
        if current_hop >= max_depth or address in self._visited:
            return

        self._visited.add(address)
        outflows = txns_by_addr.get(address, [])

        if not outflows:
            self._destinations.add(address)
            return

        for tx in outflows:
            to_addr = tx.get("to", "").lower()
            amount = float(tx.get("value", 0))
            if amount <= 0 or not to_addr:
                continue

            flow = FundFlow(
                from_addr=address,
                to_addr=to_addr,
                amount=amount,
                token=tx.get("token", "ETH"),
                tx_hash=tx.get("hash", f"0x{'0' * 64}"),
                timestamp=datetime.fromtimestamp(
                    tx.get("timestamp", datetime.now(timezone.utc).timestamp()),
                    tz=timezone.utc,
                ),
                hop_number=current_hop,
                gas_used=tx.get("gas_used"),
                gas_price=tx.get("gas_price"),
            )
            self._flows.append(flow)

            if to_addr not in txns_by_addr:
                self._destinations.add(to_addr)

            await self._trace_recursive(to_addr, txns_by_addr, max_depth, current_hop + 1)

    def _detect_layering(self) -> bool:
        """Detect layering patterns: rapid sequential transfers with amount splitting."""
        if len(self._flows) < 3:
            return False

        # Group flows by hop number
        hops: dict[int, list[FundFlow]] = defaultdict(list)
        for flow in self._flows:
            hops[flow.hop_number].append(flow)

        # Check for rapid hops with split amounts
        for hop_num in sorted(hops.keys()):
            if hop_num + 1 not in hops:
                continue

            current_flows = hops[hop_num]
            next_flows = hops[hop_num + 1]

            # Check if amounts are being split (one input -> multiple outputs)
            for flow in current_flows:
                children = [nf for nf in next_flows if nf.from_addr == flow.to_addr]
                if len(children) >= 2:
                    total_child_amount = sum(c.amount for c in children)
                    if total_child_amount > 0 and abs(flow.amount - total_child_amount) / flow.amount < 0.01:
                        logger.info(
                            "Layering detected: %.4f ETH split into %d transfers at hop %d",
                            flow.amount, len(children), hop_num,
                        )
                        return True

        # Check for rapid timing
        sorted_flows = sorted(self._flows, key=lambda f: f.timestamp)
        for i in range(len(sorted_flows) - 1):
            delta = (sorted_flows[i + 1].timestamp - sorted_flows[i].timestamp).total_seconds()
            if delta < self.config.rapid_transfer_seconds and sorted_flows[i].to_addr == sorted_flows[i + 1].from_addr:
                logger.info("Rapid hop detected: %.1f seconds between hops", delta)
                return True

        return False

    def get_flow_graph(self) -> dict[str, Any]:
        """Return the fund flow as a directed graph structure."""
        nodes: set[str] = set()
        edges: list[dict[str, Any]] = []

        for flow in self._flows:
            nodes.add(flow.from_addr)
            nodes.add(flow.to_addr)
            edges.append({
                "source": flow.from_addr,
                "target": flow.to_addr,
                "amount": flow.amount,
                "token": flow.token,
                "hop": flow.hop_number,
                "tx_hash": flow.tx_hash,
            })

        return {
            "nodes": sorted(nodes),
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
        }

    async def trace_token_flows(
        self,
        start_address: str,
        token_address: str,
        transactions: list[dict[str, Any]],
    ) -> list[FundFlow]:
        """Trace flows of a specific ERC-20 token."""
        filtered = [tx for tx in transactions if tx.get("token", "").lower() == token_address.lower()]
        result = await self.trace_funds(start_address, filtered)
        return result.get("flows", [])
