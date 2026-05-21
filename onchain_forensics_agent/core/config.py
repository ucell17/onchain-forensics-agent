"""Configuration for the On-Chain Forensics Agent."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class ForensicsConfig:
    """Central configuration for the forensics system."""

    # RPC endpoints
    ethereum_rpc: str = field(
        default_factory=lambda: os.getenv(
            "ETH_RPC_URL", "https://eth-mainnet.g.alchemy.com/v2/demo"
        )
    )
    polygon_rpc: str = field(
        default_factory=lambda: os.getenv("POLYGON_RPC_URL", "https://polygon-rpc.com")
    )
    arbitrum_rpc: str = field(
        default_factory=lambda: os.getenv("ARB_RPC_URL", "https://arb1.arbitrum.io/rpc")
    )
    optimism_rpc: str = field(
        default_factory=lambda: os.getenv("OP_RPC_URL", "https://mainnet.optimism.io")
    )

    # API keys
    etherscan_api_key: str = field(
        default_factory=lambda: os.getenv("ETHERSCAN_API_KEY", "")
    )

    # Known mixer contract addresses (lowercase)
    mixer_addresses: dict[str, str] = field(default_factory=lambda: {
        "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b": "Tornado Cash 0.1 ETH",
        "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936": "Tornado Cash 1 ETH",
        "0x910cbd523d972eb0a6f4cae4618ad62622b39dbf": "Tornado Cash 10 ETH",
        "0xa160cdab225685da1d56aa342ad8841c3b53f291": "Tornado Cash 100 ETH",
        "0x722122df12d4e14e13ac3b6895a86e84145b6967": "Tornado Cash Router",
        "0xffbac21a3aeba9ceabe2c47652928f80a498e945": "Aztec Connect",
        "0x349b5f40b2f568048a76be96455c8999f052f846": "Aztec Rollup Processor",
        "0xfa986181aec39a457542bb3494523bc1026ead83": "Railgun Proxy",
    })

    # OFAC sanctioned addresses (subset for demo)
    sanctioned_addresses: set[str] = field(default_factory=lambda: {
        "0x8576acc5c05d6ce88f4e49bf65bdf0c62f91353c",
        "0xd882cfc20f52f2599d84b8e8d58c7fb62cfe33db",
        "0x6f1ca141a28905f145986f2e77627c8b5e1bb11f",
        "0xfec8a60023265364d066a1212fde3930f6ae8da7",
        "0x19aa5fe80d31aeeb52f0844ee42e42a1dc31e178",
        "0x098b716b8aaf21512996dc57eb0615e2383e2f96",
        "0xe7e8e0e4e4c0e7e8e0e4e4c0e7e8e0e4e4c0e7e8",
        "0x2f389ce8bd8ff92de3402ffce4691d5dfc516520",
    })

    # Known hack/exploit addresses
    hack_addresses: set[str] = field(default_factory=lambda: {
        "0x098b716b8aaf21512996dc57eb0615e2383e2f96",
        "0x631fc1ea2270e98fbd9d92658ece0f5a269aa160",
    })

    # Known scam addresses
    scam_addresses: set[str] = field(default_factory=lambda: {
        "0xd882cfc20f52f2599d84b8e8d58c7fb62cfe33db",
    })

    # Analysis thresholds
    max_trace_depth: int = field(default=10)
    rapid_transfer_seconds: int = field(default=300)  # 5 minutes
    large_transfer_eth: float = field(default=10.0)
    peel_chain_min_transfers: int = field(default=5)
    sybil_min_shared_inputs: int = field(default=3)
    layering_max_hops: int = field(default=6)

    # Rate limiting
    requests_per_second: float = field(default=5.0)
    retry_attempts: int = field(default=3)
    retry_delay: float = field(default=1.0)

    # Output
    report_output_dir: str = field(default="./reports")
    log_level: str = field(default="INFO")
