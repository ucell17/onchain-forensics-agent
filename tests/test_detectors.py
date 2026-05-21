"""Tests for detectors, agents, and core models."""

from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any

from onchain_forensics_agent.core.config import ForensicsConfig
from onchain_forensics_agent.core.models import (
    ClusterGroup,
    Finding,
    FindingSeverity,
    FundFlow,
    Investigation,
    RiskLevel,
    WalletProfile,
)
from onchain_forensics_agent.detectors.layering_detector import LayeringDetector, LayeringPattern
from onchain_forensics_agent.detectors.peel_chain import PeelChainDetector, PeelChainResult
from onchain_forensics_agent.detectors.sybil_detector import SybilDetector, SybilCluster


def _run(coro):
    """Helper to run async in tests."""
    return asyncio.get_event_loop().run_until_complete(coro)


def _make_flow(
    from_addr: str = "0x" + "a" * 40,
    to_addr: str = "0x" + "b" * 40,
    amount: float = 1.0,
    token: str = "ETH",
    tx_hash: str = "0x" + "c" * 64,
    hop: int = 0,
    ts: int = 1700000000,
    chain: str = "ethereum",
) -> FundFlow:
    return FundFlow(
        from_addr=from_addr,
        to_addr=to_addr,
        amount=amount,
        token=token,
        tx_hash=tx_hash,
        timestamp=datetime.fromtimestamp(ts, tz=timezone.utc),
        hop_number=hop,
        chain=chain,
    )


# ──────────────────────────────────────────────
#  LayeringDetector tests (4)
# ──────────────────────────────────────────────

class TestLayeringDetector(unittest.TestCase):
    """Tests for the LayeringDetector."""

    def test_rapid_hops_detection(self):
        """Detect rapid sequential transfers through intermediate wallets."""
        base_ts = 1700000000
        flows = [
            _make_flow(
                from_addr=f"0x{i:040x}",
                to_addr=f"0x{i+1:040x}",
                hop=i,
                ts=base_ts + i * 60,
            )
            for i in range(5)
        ]
        detector = LayeringDetector(min_layering_hops=3)
        patterns = detector.detect(flows)
        self.assertGreater(len(patterns), 0)
        self.assertEqual(patterns[0].pattern_type, "rapid_hops")

    def test_amount_splitting_detection(self):
        """One source sends equal amounts to many destinations."""
        source = "0x" + "a" * 40
        base_ts = 1700000000
        flows = [
            _make_flow(from_addr=source, to_addr=f"0x{i:040x}", amount=1.0, ts=base_ts)
            for i in range(5)
        ]
        detector = LayeringDetector(split_threshold=3)
        patterns = detector.detect(flows)
        splitting = [p for p in patterns if p.pattern_type == "amount_splitting"]
        self.assertGreater(len(splitting), 0)

    def test_no_patterns_for_normal_flows(self):
        """Two unrelated flows should not trigger any pattern."""
        flows = [
            _make_flow(amount=5.0, ts=1700000000),
            _make_flow(amount=3.0, ts=1700000000 + 86400),  # 1 day later
        ]
        detector = LayeringDetector(min_layering_hops=5)
        patterns = detector.detect(flows)
        self.assertEqual(len(patterns), 0)

    def test_round_trip_detection(self):
        """Funds that circle back to origin should be detected."""
        base_ts = 1700000000
        a, b, c, d = [f"0x{i:040x}" for i in range(4)]
        flows = [
            _make_flow(from_addr=a, to_addr=b, ts=base_ts, hop=0),
            _make_flow(from_addr=b, to_addr=c, ts=base_ts + 30, hop=1),
            _make_flow(from_addr=c, to_addr=d, ts=base_ts + 60, hop=2),
            _make_flow(from_addr=d, to_addr=a, ts=base_ts + 90, hop=3),
        ]
        detector = LayeringDetector(min_layering_hops=3)
        patterns = detector.detect(flows)
        round_trips = [p for p in patterns if p.pattern_type == "round_trip"]
        self.assertGreater(len(round_trips), 0)

    def test_cross_chain_detection(self):
        """Address active on multiple chains should trigger cross-chain pattern."""
        addr = "0x" + "ab" * 20
        flows = [
            _make_flow(from_addr=addr, to_addr="0x" + "cd" * 20, chain="ethereum", ts=1700000000),
            _make_flow(from_addr="0x" + "ef" * 20, to_addr=addr, chain="polygon", ts=1700000001),
        ]
        detector = LayeringDetector()
        patterns = detector.detect(flows)
        cross_chain = [p for p in patterns if p.pattern_type == "cross_chain"]
        self.assertGreater(len(cross_chain), 0)


# ──────────────────────────────────────────────
#  PeelChainDetector tests (4)
# ──────────────────────────────────────────────

class TestPeelChainDetector(unittest.TestCase):
    """Tests for the PeelChainDetector."""

    def test_peel_chain_detected(self):
        """A sequence of equal small transfers from one source is a peel chain."""
        source = "0x" + "a" * 40
        flows = [
            _make_flow(from_addr=source, to_addr=f"0x{i:040x}", amount=0.5, ts=1700000000 + i * 60)
            for i in range(10)
        ]
        detector = PeelChainDetector(min_chain_length=5)
        result = detector.detect(flows)
        self.assertTrue(result.detected)
        self.assertEqual(result.chain_length, 10)
        self.assertGreater(result.unique_recipients, 0)

    def test_no_peel_chain_short_sequence(self):
        """Too few transfers should not be flagged."""
        source = "0x" + "a" * 40
        flows = [
            _make_flow(from_addr=source, to_addr=f"0x{i:040x}", amount=0.5)
            for i in range(2)
        ]
        detector = PeelChainDetector(min_chain_length=5)
        result = detector.detect(flows)
        self.assertFalse(result.detected)

    def test_peel_chain_from_transactions(self):
        """Detect peel chain from raw transaction dicts."""
        source = "0x" + "a" * 40
        txns = [
            {"from": source, "to": f"0x{i:040x}", "value": 0.1, "hash": f"0x{i:064x}", "token": "ETH"}
            for i in range(8)
        ]
        detector = PeelChainDetector(min_chain_length=5)
        result = detector.detect_from_transactions(txns)
        self.assertTrue(result.detected)

    def test_empty_flows(self):
        """Empty flow list should return not-detected."""
        detector = PeelChainDetector()
        result = detector.detect([])
        self.assertFalse(result.detected)
        self.assertEqual(result.chain_length, 0)

    def test_peel_chain_confidence(self):
        """Confidence should be > 0 for a clear peel chain."""
        source = "0x" + "a" * 40
        flows = [
            _make_flow(from_addr=source, to_addr=f"0x{i:040x}", amount=0.1, ts=1700000000 + i * 60)
            for i in range(15)
        ]
        detector = PeelChainDetector(min_chain_length=5)
        result = detector.detect(flows)
        self.assertTrue(result.detected)
        self.assertGreater(result.confidence, 0.5)


# ──────────────────────────────────────────────
#  SybilDetector tests (4)
# ──────────────────────────────────────────────

class TestSybilDetector(unittest.TestCase):
    """Tests for the SybilDetector."""

    def test_common_input_sybil(self):
        """Multiple wallets sending to the same destination simultaneously."""
        source = "0x" + "aa" * 20
        addr_a = "0x" + "bb" * 20
        addr_b = "0x" + "cc" * 20
        dest = "0x" + "dd" * 20
        base_ts = 1700000000

        flows = []
        for i in range(5):
            flows.append(_make_flow(from_addr=source, to_addr=dest, ts=base_ts + i))
            flows.append(_make_flow(from_addr=addr_a, to_addr=dest, ts=base_ts + i))
            flows.append(_make_flow(from_addr=addr_b, to_addr=dest, ts=base_ts + i))

        detector = SybilDetector(min_shared_inputs=3, timing_window_seconds=2)
        clusters = detector.detect(flows)
        self.assertGreater(len(clusters), 0)

    def test_no_sybil_unique_wallets(self):
        """Distinct wallets at different times should produce no clusters."""
        flows = [
            _make_flow(from_addr=f"0x{i:040x}", to_addr=f"0x{i+100:040x}", ts=1700000000 + i * 86400)
            for i in range(5)
        ]
        detector = SybilDetector(min_shared_inputs=3)
        clusters = detector.detect(flows)
        self.assertEqual(len(clusters), 0)

    def test_timing_correlation(self):
        """Wallets transacting at nearly the same time should be correlated."""
        base_ts = 1700000000
        addr_a = "0x" + "aa" * 20
        addr_b = "0x" + "bb" * 20
        addr_c = "0x" + "cc" * 20

        flows = [
            _make_flow(from_addr=addr_a, to_addr="0x" + "dd" * 20, ts=base_ts),
            _make_flow(from_addr=addr_b, to_addr="0x" + "ee" * 20, ts=base_ts + 1),
            _make_flow(from_addr=addr_c, to_addr="0x" + "ff" * 20, ts=base_ts + 2),
        ]
        detector = SybilDetector(min_cluster_size=2, timing_window_seconds=10)
        clusters = detector.detect(flows)
        self.assertGreater(len(clusters), 0)

    def test_common_funding_source(self):
        """Wallets funded from the same source should cluster."""
        funder = "0x" + "ff" * 20
        funded_wallets = [f"0x{i:040x}" for i in range(5)]

        flows = [
            _make_flow(from_addr=funder, to_addr=w, amount=1.0, ts=1700000000 + i)
            for i, w in enumerate(funded_wallets)
        ]
        detector = SybilDetector(min_cluster_size=2)
        clusters = detector.detect(flows)
        self.assertGreater(len(clusters), 0)

    def test_sybil_cluster_has_characteristics(self):
        """Detected clusters should include characteristic labels."""
        source = "0x" + "aa" * 20
        dest = "0x" + "dd" * 20
        addr_a = "0x" + "bb" * 20
        addr_b = "0x" + "cc" * 20

        flows = []
        for i in range(5):
            flows.append(_make_flow(from_addr=source, to_addr=dest, ts=1700000000 + i))
            flows.append(_make_flow(from_addr=addr_a, to_addr=dest, ts=1700000000 + i))
            flows.append(_make_flow(from_addr=addr_b, to_addr=dest, ts=1700000000 + i))

        detector = SybilDetector(min_shared_inputs=3, timing_window_seconds=2)
        clusters = detector.detect(flows)
        self.assertGreater(len(clusters), 0)
        # Each cluster should have at least one characteristic
        self.assertGreater(len(clusters[0].characteristics), 0)


# ──────────────────────────────────────────────
#  Core model tests
# ──────────────────────────────────────────────

class TestWalletProfile(unittest.TestCase):
    """Tests for WalletProfile model."""

    def test_valid_wallet_profile(self):
        profile = WalletProfile(
            address="0x" + "a" * 40,
            balance=1.5,
            tx_count=100,
            risk_score=0.3,
            labels=["active", "high-volume"],
        )
        self.assertEqual(profile.tx_count, 100)
        self.assertEqual(len(profile.labels), 2)
        self.assertAlmostEqual(profile.risk_score, 0.3)

    def test_address_validation_lowercase(self):
        profile = WalletProfile(address="0x" + "A" * 40)
        self.assertEqual(profile.address, "0x" + "a" * 40)

    def test_address_validation_bad_prefix(self):
        with self.assertRaises(ValueError):
            WalletProfile(address="1x" + "a" * 40)

    def test_address_validation_bad_length(self):
        with self.assertRaises(ValueError):
            WalletProfile(address="0x" + "a" * 10)

    def test_fingerprint(self):
        now = datetime.now(timezone.utc)
        profile = WalletProfile(
            address="0x" + "a" * 40,
            balance=5.0,
            tx_count=200,
            first_seen=now - timedelta(days=30),
            last_seen=now,
            risk_score=0.5,
            labels=["test"],
            avg_tx_value=0.1,
            avg_gas_price=50.0,
        )
        fp = profile.fingerprint()
        self.assertEqual(fp["activity_span_days"], 30)
        self.assertEqual(fp["tx_count"], 200)
        self.assertFalse(fp["is_contract"])


class TestFundFlow(unittest.TestCase):
    """Tests for FundFlow model."""

    def test_valid_flow(self):
        flow = _make_flow(amount=2.5)
        self.assertEqual(flow.amount, 2.5)
        self.assertEqual(flow.token, "ETH")
        self.assertEqual(flow.hop_number, 0)

    def test_flow_validation_negative_amount(self):
        with self.assertRaises(ValueError):
            _make_flow(amount=-1.0)

    def test_flow_validation_bad_hash(self):
        with self.assertRaises(ValueError):
            _make_flow(tx_hash="not_a_hash")


class TestInvestigation(unittest.TestCase):
    """Tests for Investigation model."""

    def test_create_investigation(self):
        inv = Investigation(investigation_id="inv-001", target_address="0x" + "a" * 40)
        self.assertEqual(inv.risk_level, RiskLevel.LOW)
        self.assertEqual(len(inv.findings), 0)
        self.assertFalse(inv.mixer_usage)

    def test_add_finding_updates_risk(self):
        inv = Investigation(investigation_id="inv-002", target_address="0x" + "a" * 40)
        finding = Finding(
            id="f-001",
            title="Test Finding",
            description="Test description",
            severity=FindingSeverity.CRITICAL,
        )
        inv.add_finding(finding)
        self.assertEqual(len(inv.findings), 1)
        self.assertEqual(inv.risk_level, RiskLevel.CRITICAL)
        self.assertGreater(inv.risk_score, 0.7)

    def test_multiple_findings_risk_escalation(self):
        inv = Investigation(investigation_id="inv-003", target_address="0x" + "a" * 40)
        inv.add_finding(Finding(id="f1", title="T1", description="D1", severity=FindingSeverity.INFO))
        self.assertEqual(inv.risk_level, RiskLevel.LOW)

        inv.add_finding(Finding(id="f2", title="T2", description="D2", severity=FindingSeverity.WARNING))
        inv.add_finding(Finding(id="f3", title="T3", description="D3", severity=FindingSeverity.ALERT))
        self.assertIn(inv.risk_level, (RiskLevel.MEDIUM, RiskLevel.HIGH))

    def test_critical_findings_property(self):
        inv = Investigation(investigation_id="inv-004", target_address="0x" + "a" * 40)
        inv.add_finding(Finding(id="f1", title="T1", description="D1", severity=FindingSeverity.CRITICAL))
        inv.add_finding(Finding(id="f2", title="T2", description="D2", severity=FindingSeverity.INFO))
        self.assertEqual(len(inv.critical_findings), 1)


# ──────────────────────────────────────────────
#  Agent tests
# ──────────────────────────────────────────────

class TestSanctionsScanner(unittest.TestCase):
    """Tests for the SanctionsScannerAgent."""

    def test_scan_sanctioned_address(self):
        from onchain_forensics_agent.agents.sanctions_scanner import SanctionsScannerAgent

        scanner = SanctionsScannerAgent()
        sanctioned = list(ForensicsConfig().sanctioned_addresses)[0]
        result = _run(scanner.scan_address(sanctioned))
        self.assertTrue(result["sanctioned"])
        self.assertGreater(result["risk_score"], 0)

    def test_scan_clean_address(self):
        from onchain_forensics_agent.agents.sanctions_scanner import SanctionsScannerAgent

        scanner = SanctionsScannerAgent()
        result = _run(scanner.scan_address("0x" + "de" * 20))
        self.assertFalse(result["sanctioned"])
        self.assertEqual(result["risk_score"], 0.0)

    def test_scan_multiple_addresses(self):
        from onchain_forensics_agent.agents.sanctions_scanner import SanctionsScannerAgent

        scanner = SanctionsScannerAgent()
        sanctioned = list(ForensicsConfig().sanctioned_addresses)[0]
        result = _run(scanner.scan_addresses([sanctioned, "0x" + "de" * 20]))
        self.assertEqual(result["total_scanned"], 2)
        self.assertEqual(result["flagged"], 1)


class TestReportGenerator(unittest.TestCase):
    """Tests for the ReportGeneratorAgent."""

    def test_generate_report(self):
        from onchain_forensics_agent.agents.report_generator import ReportGeneratorAgent

        inv = Investigation(investigation_id="rpt-001", target_address="0x" + "a" * 40)
        inv.add_finding(Finding(
            id="f1", title="Test", description="Test finding",
            severity=FindingSeverity.WARNING,
        ))
        gen = ReportGeneratorAgent()
        report = _run(gen.generate_report(inv))
        self.assertIn("meta", report)
        self.assertIn("executive_summary", report)
        self.assertEqual(len(report["findings"]), 1)

    def test_markdown_output(self):
        from onchain_forensics_agent.agents.report_generator import ReportGeneratorAgent

        inv = Investigation(investigation_id="rpt-002", target_address="0x" + "a" * 40)
        gen = ReportGeneratorAgent()
        report = _run(gen.generate_report(inv))
        md = gen.to_markdown(report)
        self.assertIn("# Investigation Report", md)
        self.assertIn("Risk Assessment", md)


class TestMixerDetector(unittest.TestCase):
    """Tests for the MixerDetectorAgent."""

    def test_mixer_deposit_detection(self):
        from onchain_forensics_agent.agents.mixer_detector import MixerDetectorAgent

        config = ForensicsConfig()
        mixer_addr = list(config.mixer_addresses.keys())[0]
        address = "0x" + "ab" * 20

        txns = [{
            "from": address,
            "to": mixer_addr,
            "value": 1.0,
            "hash": "0x" + "cc" * 32,
            "timestamp": 1700000000,
        }]

        detector = MixerDetectorAgent(config)
        result = _run(detector.analyze(address, txns))
        self.assertEqual(result["mixer_interaction_count"], 1)
        self.assertTrue(result["mixer_interactions"][0]["type"] == "deposit")

    def test_no_mixer_activity(self):
        from onchain_forensics_agent.agents.mixer_detector import MixerDetectorAgent

        detector = MixerDetectorAgent()
        result = _run(detector.analyze("0x" + "ab" * 20, []))
        self.assertEqual(result["mixer_interaction_count"], 0)
        self.assertEqual(result["overall_risk"], "low")


class TestClusterGroup(unittest.TestCase):
    """Tests for ClusterGroup model."""

    def test_cluster_creation(self):
        cluster = ClusterGroup(
            cluster_id="c-001",
            addresses=["0x" + "a" * 40, "0x" + "b" * 40],
            confidence=0.85,
            shared_characteristics=["common-input-heuristic"],
        )
        self.assertEqual(cluster.size, 2)
        self.assertAlmostEqual(cluster.confidence, 0.85)


if __name__ == "__main__":
    unittest.main()
