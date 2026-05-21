# On-Chain Forensics Agent

A multi-agent blockchain forensics system for wallet analysis, fund tracing, and investigation. Built for compliance teams, security researchers, and blockchain analysts to detect suspicious on-chain activity including money laundering, mixer usage, sanctions violations, and Sybil attacks.

## Architecture

The system is composed of **6 specialized agents** that work together to provide comprehensive blockchain forensics:

| Agent | Description |
|---|---|
| **WalletProfilerAgent** | Behavioral fingerprinting of wallets — analyzes tx patterns, timing, gas usage, token holdings, and generates risk scores |
| **FundTracerAgent** | Multi-hop fund flow tracing with configurable depth, detects layering and structuring patterns |
| **MixerDetectorAgent** | Detects interactions with Tornado Cash, Aztec Connect, Railgun, and peel chain patterns |
| **ClusterAnalyzerAgent** | Clusters related wallets using common-input heuristic, timing correlation, gas price fingerprinting, and funding source analysis |
| **SanctionsScannerAgent** | Checks addresses against OFAC SDN list, known scam addresses, and hack/exploit-related addresses |
| **ReportGeneratorAgent** | Generates comprehensive investigation reports with evidence chains, risk scoring, and visual fund flow representations |

### Project Structure

```
onchain_forensics_agent/
├── core/              # Pydantic models (FundFlow, Investigation, WalletProfile) and configuration
│   ├── models.py      # Core data models with validation
│   └── config.py      # Central configuration (RPC endpoints, mixer addresses, sanctions lists)
├── agents/            # 6 AI agents for each analysis task
│   ├── wallet_profiler.py
│   ├── fund_tracer.py
│   ├── mixer_detector.py
│   ├── cluster_analyzer.py
│   ├── sanctions_scanner.py
│   └── report_generator.py
├── detectors/         # Pattern detection algorithms
│   ├── layering_detector.py   # Money laundering layering patterns
│   ├── peel_chain.py          # Peel chain detection
│   └── sybil_detector.py      # Sybil attack detection
├── tracers/           # Fund flow tracing engines
│   └── flow_tracer.py         # Multi-hop tracer with token tracking
├── dashboard/         # Investigation monitoring
│   └── monitor.py             # Real-time dashboard
├── cli.py             # Command-line interface (argparse)
└── main.py            # Entry point
```

## Features

- **Layering Detection** — Rapid hops, amount splitting, cross-chain movement, round-trip patterns
- **Peel Chain Detection** — Sequential small transfers depleting a large source
- **Sybil Detection** — Common-input heuristic, timing correlation, gas price fingerprinting, funding source analysis
- **Mixer Detection** — Tornado Cash (0.1/1/10/100 ETH pools), Aztec Connect, Railgun
- **Sanctions Screening** — OFAC SDN list, known scams, hack/exploit addresses
- **Risk Scoring** — Automated risk level classification (LOW/MEDIUM/HIGH/CRITICAL)
- **Report Generation** — JSON and Markdown output with evidence chains
- **ASCII Dashboard** — Real-time investigation monitoring

## Quick Start

```bash
# Install the package
pip install -e ".[full]"

# Run a full investigation
onchain-forensics investigate 0x1234...abcd

# Trace fund flows
onchain-forensics trace 0x1234...abcd --depth 10

# Scan for sanctions hits
onchain-forensics scan 0x1234...abcd 0x5678...efgh

# Analyze wallet clusters
onchain-forensics cluster --transactions-file txns.json

# Generate a report
onchain-forensics report --format markdown --output report.md

# Launch dashboard
onchain-forensics dashboard
```

## Running Tests

```bash
pip install -e ".[dev]"
python -m pytest tests/ -v
```

## Tech Stack

- **Python 3.10+** — Type hints, dataclasses, async/await
- **Pydantic** — Data validation and serialization
- **aiohttp** — Async HTTP client for RPC/API calls
- **web3** — Ethereum interaction library
- **PyYAML** — Configuration parsing
- **unittest / pytest** — Testing framework

## Configuration

The system uses environment variables for RPC endpoints and API keys:

| Variable | Description | Default |
|---|---|---|
| `ETH_RPC_URL` | Ethereum RPC endpoint | Alchemy demo |
| `POLYGON_RPC_URL` | Polygon RPC endpoint | polygon-rpc.com |
| `ARB_RPC_URL` | Arbitrum RPC endpoint | arb1.arbitrum.io |
| `OP_RPC_URL` | Optimism RPC endpoint | mainnet.optimism.io |
| `ETHERSCAN_API_KEY` | Etherscan API key | (empty) |

## License

MIT
