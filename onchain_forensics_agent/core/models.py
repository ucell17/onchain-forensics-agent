"""Pydantic models for on-chain forensics data structures."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class RiskLevel(str, enum.Enum):
    """Risk classification levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TokenType(str, enum.Enum):
    """Supported token types."""

    ETH = "ETH"
    ERC20 = "ERC20"
    ERC721 = "ERC721"
    ERC1155 = "ERC1155"


class FindingSeverity(str, enum.Enum):
    """Severity of an investigation finding."""

    INFO = "info"
    WARNING = "warning"
    ALERT = "alert"
    CRITICAL = "critical"


class Finding(BaseModel):
    """A single investigation finding."""

    id: str = Field(..., description="Unique finding identifier")
    title: str = Field(..., description="Short description")
    description: str = Field(..., description="Detailed explanation")
    severity: FindingSeverity = Field(..., description="Finding severity")
    evidence: list[str] = Field(default_factory=list, description="Supporting evidence")
    related_addresses: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        use_enum_values = True


class WalletProfile(BaseModel):
    """Profile of a blockchain wallet with behavioral analysis."""

    address: str = Field(..., description="Wallet address (hex)")
    balance: float = Field(default=0.0, description="Current ETH balance")
    tx_count: int = Field(default=0, description="Total transaction count")
    first_seen: Optional[datetime] = Field(default=None, description="First activity timestamp")
    last_seen: Optional[datetime] = Field(default=None, description="Last activity timestamp")
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Risk score 0-1")
    labels: list[str] = Field(default_factory=list, description="Wallet labels/tags")
    token_holdings: dict[str, float] = Field(default_factory=dict, description="Token balances")
    avg_tx_value: float = Field(default=0.0, description="Average transaction value in ETH")
    avg_gas_price: float = Field(default=0.0, description="Average gas price in Gwei")
    unique_interactions: int = Field(default=0, description="Unique addresses interacted with")
    creation_date: Optional[datetime] = Field(default=None, description="Contract creation date if applicable")
    is_contract: bool = Field(default=False, description="Whether this is a contract address")

    @field_validator("address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        v = v.strip()
        if not v.startswith("0x"):
            raise ValueError("Address must start with 0x")
        if len(v) != 42:
            raise ValueError("Address must be 42 characters")
        return v.lower()

    def fingerprint(self) -> dict[str, object]:
        """Generate behavioral fingerprint of this wallet."""
        return {
            "address": self.address,
            "activity_span_days": (
                (self.last_seen - self.first_seen).days
                if self.first_seen and self.last_seen
                else 0
            ),
            "tx_count": self.tx_count,
            "avg_tx_value": round(self.avg_tx_value, 6),
            "avg_gas_price": round(self.avg_gas_price, 2),
            "risk_score": self.risk_score,
            "is_contract": self.is_contract,
            "label_count": len(self.labels),
            "token_diversity": len(self.token_holdings),
        }


class FundFlow(BaseModel):
    """Represents a single fund transfer in a flow graph."""

    from_addr: str = Field(..., description="Sender address")
    to_addr: str = Field(..., description="Receiver address")
    amount: float = Field(..., ge=0.0, description="Transfer amount")
    token: str = Field(default="ETH", description="Token symbol or address")
    tx_hash: str = Field(..., description="Transaction hash")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    hop_number: int = Field(default=0, ge=0, description="Hop index in trace")
    chain: str = Field(default="ethereum", description="Blockchain network")
    gas_used: Optional[int] = Field(default=None, description="Gas consumed")
    gas_price: Optional[float] = Field(default=None, description="Gas price in Gwei")

    @field_validator("from_addr", "to_addr")
    @classmethod
    def validate_hex_addr(cls, v: str) -> str:
        v = v.strip().lower()
        if not v.startswith("0x"):
            raise ValueError("Address must start with 0x")
        return v

    @field_validator("tx_hash")
    @classmethod
    def validate_tx_hash(cls, v: str) -> str:
        v = v.strip().lower()
        if not v.startswith("0x"):
            raise ValueError("Transaction hash must start with 0x")
        return v


class Investigation(BaseModel):
    """Complete investigation result for a target address."""

    investigation_id: str = Field(..., description="Unique investigation ID")
    target_address: str = Field(..., description="Primary address under investigation")
    findings: list[Finding] = Field(default_factory=list)
    risk_level: RiskLevel = Field(default=RiskLevel.LOW)
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    fund_sources: list[str] = Field(default_factory=list, description="Source wallet addresses")
    fund_destinations: list[str] = Field(default_factory=list, description="Destination wallet addresses")
    mixer_usage: bool = Field(default=False, description="Whether mixer interaction detected")
    sanctions_hit: bool = Field(default=False, description="Whether sanctioned address found")
    total_funds_traced: float = Field(default=0.0, description="Total ETH traced")
    trace_depth: int = Field(default=0, description="Number of hops traced")
    fund_flows: list[FundFlow] = Field(default_factory=list)
    cluster_groups: list[ClusterGroup] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = Field(default=None)
    status: str = Field(default="pending", description="Investigation status")

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def critical_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == FindingSeverity.CRITICAL]

    def add_finding(self, finding: Finding) -> None:
        """Add a finding and update risk level."""
        self.findings.append(finding)
        self._recalculate_risk()

    def _recalculate_risk(self) -> None:
        """Recalculate risk score based on findings."""
        if not self.findings:
            self.risk_score = 0.0
            self.risk_level = RiskLevel.LOW
            return
        severity_weights = {
            FindingSeverity.INFO: 0.1,
            FindingSeverity.WARNING: 0.3,
            FindingSeverity.ALERT: 0.6,
            FindingSeverity.CRITICAL: 1.0,
        }
        max_weight = max(severity_weights.get(f.severity, 0) for f in self.findings)
        count_factor = min(len(self.findings) * 0.05, 0.3)
        self.risk_score = min(max_weight + count_factor, 1.0)
        if self.risk_score >= 0.8:
            self.risk_level = RiskLevel.CRITICAL
        elif self.risk_score >= 0.6:
            self.risk_level = RiskLevel.HIGH
        elif self.risk_score >= 0.3:
            self.risk_level = RiskLevel.MEDIUM
        else:
            self.risk_level = RiskLevel.LOW


class ClusterGroup(BaseModel):
    """A group of wallets believed to be controlled by the same entity."""

    cluster_id: str = Field(..., description="Unique cluster identifier")
    addresses: list[str] = Field(..., min_length=1)
    confidence: float = Field(..., ge=0.0, le=1.0, description="Clustering confidence")
    shared_characteristics: list[str] = Field(default_factory=list)
    estimated_total_balance: float = Field(default=0.0)
    primary_address: Optional[str] = Field(default=None, description="Most active address")

    @property
    def size(self) -> int:
        return len(self.addresses)
