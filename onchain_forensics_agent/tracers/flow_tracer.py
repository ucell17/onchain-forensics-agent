"""Multi-hop fund flow tracer with configurable depth and token tracking."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import FundFlow

logger = logging.getLogger(__name__)


@dataclass
class TraceResult:
    """Result of a fund flow trace."""

    start_address: str
    flows: list[FundFlow] = field(default_factory=list)
    visited_addresses: set[str] = field(default_factory=set)
    source_addresses: list[str] = field(default_factory=list)
    destination_addresses: list[str] = field(default_factory=list)
    max_depth_reached: int = 0
    total_volume: float = 0.0
    token_volumes: dict[str, float] = field(default_factory=dict)


class FlowTracer:
    """Multi-hop fund flow tracer supporting ETH and ERC-20 tokens.

    Features:
    - Configurable trace depth
    - Token-aware tracing (ETH and ERC-20)
    - Bidirectional tracing (forward and backward)
    - Parallel branch tracing
    """

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()
        self._visited: set[str] = set()
        self._flows: list[FundFlow] = []

    async def trace(
        self,
        address: str,
        transactions: list[dict[str, Any]],
        max_depth: Optional[int] = None,
        direction: str = "forward",
        token_filter: Optional[str] = None,
    ) -> TraceResult:
        """Trace fund flows from an address.

        Args:
            address: Starting address.
            transactions: Transaction data.
            max_depth: Maximum trace depth.
            direction: 'forward' (outgoing) or 'backward' (incoming).
            token_filter: Optional token address/symbol to filter by.

        Returns:
            TraceResult with all discovered flows.
        """
        self._visited.clear()
        self._flows.clear()

        depth = max_depth or self.config.max_trace_depth
        filtered_txns = transactions
        if token_filter:
            filtered_txns = [tx for tx in transactions if tx.get("token", "").lower() == token_filter.lower()]

        tx_index = self._build_index(filtered_txns, direction)

        await self._trace_recursive(
            address.lower(),
            tx_index,
            depth,
            0,
            direction,
        )

        # Compute sources and destinations
        sources: set[str] = set()
        destinations: set[str] = set()
        for flow in self._flows:
            destinations.add(flow.to_addr)
            sources.add(flow.from_addr)

        # Sources have no incoming flows, destinations have no outgoing flows
        flow_froms = {f.from_addr for f in self._flows}
        flow_tos = {f.to_addr for f in self._flows}
        true_sources = sources - flow_tos
        true_destinations = destinations - flow_froms

        # Token volumes
        token_volumes: dict[str, float] = defaultdict(float)
        for flow in self._flows:
            token_volumes[flow.token] += flow.amount

        return TraceResult(
            start_address=address.lower(),
            flows=self._flows,
            visited_addresses=self._visited,
            source_addresses=sorted(true_sources),
            destination_addresses=sorted(true_destinations),
            max_depth_reached=max((f.hop_number for f in self._flows), default=0),
            total_volume=sum(f.amount for f in self._flows),
            token_volumes=dict(token_volumes),
        )

    def _build_index(
        self,
        transactions: list[dict[str, Any]],
        direction: str,
    ) -> dict[str, list[dict[str, Any]]]:
        """Build transaction index by address."""
        index: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for tx in transactions:
            if direction == "forward":
                addr = tx.get("from", "").lower()
            else:
                addr = tx.get("to", "").lower()
            if addr:
                index[addr].append(tx)
        return index

    async def _trace_recursive(
        self,
        address: str,
        tx_index: dict[str, list[dict[str, Any]]],
        max_depth: int,
        current_depth: int,
        direction: str,
    ) -> None:
        """Recursively trace through the transaction graph."""
        if current_depth >= max_depth or address in self._visited:
            return

        self._visited.add(address)
        txns = tx_index.get(address, [])

        if not txns:
            return

        for tx in txns:
            from_addr = tx.get("from", "").lower()
            to_addr = tx.get("to", "").lower()
            amount = float(tx.get("value", 0))

            if amount <= 0:
                continue

            neighbor = to_addr if direction == "forward" else from_addr
            if not neighbor:
                continue

            flow = FundFlow(
                from_addr=from_addr,
                to_addr=to_addr,
                amount=amount,
                token=tx.get("token", "ETH"),
                tx_hash=tx.get("hash", f"0x{'0' * 64}"),
                timestamp=datetime.fromtimestamp(
                    tx.get("timestamp", datetime.now(timezone.utc).timestamp()),
                    tz=timezone.utc,
                ),
                hop_number=current_depth,
                gas_used=tx.get("gas_used"),
                gas_price=tx.get("gas_price"),
            )
            self._flows.append(flow)

            await self._trace_recursive(
                neighbor, tx_index, max_depth, current_depth + 1, direction
            )

    async def trace_both_directions(
        self,
        address: str,
        transactions: list[dict[str, Any]],
        max_depth: Optional[int] = None,
    ) -> dict[str, TraceResult]:
        """Trace both incoming and outgoing flows from an address."""
        forward = await self.trace(address, transactions, max_depth, "forward")
        backward = await self.trace(address, transactions, max_depth, "backward")
        return {"forward": forward, "backward": backward}

    async def trace_token(
        self,
        address: str,
        token_address: str,
        transactions: list[dict[str, Any]],
        max_depth: Optional[int] = None,
    ) -> TraceResult:
        """Trace flows of a specific token."""
        return await self.trace(address, transactions, max_depth, "forward", token_address)
