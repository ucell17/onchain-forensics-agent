"""Setup script for On-Chain Forensics Agent."""

from setuptools import setup, find_packages

setup(
    name="onchain-forensics-agent",
    version="1.0.0",
    description="Multi-agent blockchain forensics system for wallet analysis, fund tracing, and investigation",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="MiMo Research",
    python_requires=">=3.10",
    packages=find_packages(),
    install_requires=[
        "pydantic>=2.0,<3.0",
        "aiohttp>=3.9,<4.0",
    ],
    extras_require={
        "full": [
            "web3>=6.0,<8.0",
            "click>=8.0,<9.0",
            "rich>=13.0,<14.0",
        ],
        "dev": [
            "pytest>=7.0",
            "pytest-asyncio>=0.21",
        ],
    },
    entry_points={
        "console_scripts": [
            "onchain-forensics=onchain_forensics_agent.cli:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
    ],
)
