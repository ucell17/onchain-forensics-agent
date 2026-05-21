"""On-Chain Forensics Agent — Main entry point."""

from __future__ import annotations

import asyncio
import logging
import sys

from .cli import async_main


def main() -> None:
    """Run the On-Chain Forensics Agent CLI."""
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
