"""WalletProfilerAgent — Analyzes wallet behavior and builds behavioral fingerprints."""

from __future__ import annotations

import asyncio
import logging
import statistics
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Optional

from ..core.config import ForensicsConfig
from ..core.models import Finding, FindingSeverity, WalletProfile

logger = logging.getLogger(__name__)


class WalletProfilerAgent:
    """Analyzes wallet behavior including tx patterns, timing, gas usage, and token holdings.

    Builds a behavioral fingerprint that can be used for clustering and risk assessment.
    """

    def __init__(self, config: Optional[ForensicsConfig] = None) -> None:
        self.config = config or ForensicsConfig()
        self._cache: dict[str, WalletProfile] = {}

    async def profile_wallet(
        self,
        address: str,
        transactions: Optional[list[dict[str, Any]]] = None,
    ) -> WalletProfile:
        """Build a complete wallet profile from transaction data.

        Args:
            address: The wallet address to profile.
            transactions: Pre-fetched transaction data. If None, uses mock data.

        Returns:
            A complete WalletProfile with behavioral analysis.
        """
        address = address.lower().strip()
        if address in self._cache:
            return self._cache[address]

        txns = transactions or await self._fetch_transactions(address)
        profile = self._build_profile(address, txns)
        self._cache[address] = profile
        logger.info("Profiled wallet %s: %d txs, risk=%.2f", address, profile.tx_count, profile.risk_score)
        return profile

    async def _fetch_transactions(self, address: str) -> list[dict[str, Any]]:
        """Fetch transactions for an address (mock for offline analysis)."""
        logger.debug("Using mock transaction data for %s", address)
        return []

    def _build_profile(self, address: str, txns: list[dict[str, Any]]) -> WalletProfile:
        """Build a WalletProfile from raw transaction data."""
        if not txns:
            return WalletProfile(address=address, balance=0.0, tx_count=0)

        timestamps = []
        values = []
        gas_prices = []
        counterparties: set[str] = set()
        token_holdings: dict[str, float] = Counter()

        for tx in txns:
            ts = tx.get("timestamp")
            if isinstance(ts, (int, float)):
                timestamps.append(datetime.fromtimestamp(ts, tz=timezone.utc))
            elif isinstance(ts, datetime):
                timestamps.append(ts)

            value = float(tx.get("value", 0))
            values.append(value)

            gp = tx.get("gas_price")
            if gp is not None:
                gas_prices.append(float(gp))

            to_addr = tx.get("to", "")
            from_addr = tx.get("from", "")
            if to_addr and to_addr.lower() != address:
                counterparties.add(to_addr.lower())
            if from_addr and from_addr.lower() != address:
                counterparties.add(from_addr.lower())

            token = tx.get("token", "ETH")
            token_holdings[token] = token_holdings.get(token, 0) + value

        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None
        avg_value = statistics.mean(values) if values else 0.0
        avg_gas = statistics.mean(gas_prices) if gas_prices else 0.0

        profile = WalletProfile(
            address=address,
            balance=txns[-1].get("balance", 0.0),
            tx_count=len(txns),
            first_seen=first_seen,
            last_seen=last_seen,
            avg_tx_value=avg_value,
            avg_gas_price=avg_gas,
            unique_interactions=len(counterparties),
            token_holdings=dict(token_holdings),
            is_contract=txns[0].get("is_contract", False),
        )

        # Behavioral risk analysis
        risk_score = self._calculate_risk_score(profile, txns)
        profile.risk_score = risk_score
        profile.labels = self._generate_labels(profile, txns)

        return profile

    def _calculate_risk_score(self, profile: WalletProfile, txns: list[dict[str, Any]]) -> float:
        """Calculate risk score based on behavioral signals."""
        score = 0.0

        # High transaction volume in short period
        if profile.first_seen and profile.last_seen:
            span_days = max((profile.last_seen - profile.first_seen).days, 1)
            tx_per_day = profile.tx_count / span_days
            if tx_per_day > 100:
                score += 0.2
            elif tx_per_day > 50:
                score += 0.1

        # Interaction with many unique addresses (potential mixer/exchange)
        if profile.unique_interactions > 500:
            score += 0.2
        elif profile.unique_interactions > 100:
            score += 0.1

        # Round number transactions (mixer-like pattern)
        round_values = sum(1 for tx in txns if self._is_round_value(float(tx.get("value", 0))))
        if txns and round_values / len(txns) > 0.7:
            score += 0.15

        # Very high gas prices (priority/MEV)
        if profile.avg_gas_price > 200:
            score += 0.1

        # Large single transactions
        max_val = max((float(tx.get("value", 0)) for tx in txns), default=0)
        if max_val > 100:
            score += 0.15

        return min(score, 1.0)

    def _is_round_value(self, value: float) -> bool:
        """Check if a value is suspiciously round (0.1, 1, 10, 100 ETH)."""
        if value == 0:
            return False
        round_values = [0.01, 0.1, 0.5, 1.0, 10.0, 100.0, 1000.0]
        return any(abs(value - rv) / rv < 0.001 for rv in round_values)

    def _generate_labels(self, profile: WalletProfile, txns: list[dict[str, Any]]) -> list[str]:
        """Generate descriptive labels based on wallet behavior."""
        labels: list[str] = []

        if profile.is_contract:
            labels.append("contract")

        if profile.tx_count > 10000:
            labels.append("high-volume")
        elif profile.tx_count < 5:
            labels.append("dormant")

        if profile.unique_interactions > 500:
            labels.append("hub")

        if profile.avg_gas_price > 150:
            labels.append("high-gas-user")

        if self._is_round_value(profile.avg_tx_value):
            labels.append("round-value-user")

        return labels

    async def compare_wallets(self, addr_a: str, addr_b: str) -> dict[str, Any]:
        """Compare two wallets for behavioral similarity."""
        profile_a = await self.profile_wallet(addr_a)
        profile_b = await self.profile_wallet(addr_b)

        fp_a = profile_a.fingerprint()
        fp_b = profile_b.fingerprint()

        similarity = 0.0
        shared_labels = set(profile_a.labels) & set(profile_b.labels)
        if shared_labels:
            similarity += len(shared_labels) * 0.15

        # Gas price similarity
        if profile_a.avg_gas_price > 0 and profile_b.avg_gas_price > 0:
            gas_ratio = min(profile_a.avg_gas_price, profile_b.avg_gas_price) / max(profile_a.avg_gas_price, profile_b.avg_gas_price)
            similarity += gas_ratio * 0.2

        # Value pattern similarity
        if profile_a.avg_tx_value > 0 and profile_b.avg_tx_value > 0:
            val_ratio = min(profile_a.avg_tx_value, profile_b.avg_tx_value) / max(profile_a.avg_tx_value, profile_b.avg_tx_value)
            similarity += val_ratio * 0.2

        return {
            "address_a": addr_a,
            "address_b": addr_b,
            "similarity": min(similarity, 1.0),
            "shared_labels": list(shared_labels),
            "profile_a": fp_a,
            "profile_b": fp_b,
        }
