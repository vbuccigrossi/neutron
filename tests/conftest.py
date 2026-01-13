"""Pytest configuration and fixtures for Neutron tests."""

import pytest
import tempfile
import shutil
from pathlib import Path
from neutron.core.config import Config


@pytest.fixture
def temp_dir():
    """Create a temporary directory for test files."""
    temp_path = tempfile.mkdtemp()
    yield Path(temp_path)
    shutil.rmtree(temp_path, ignore_errors=True)


@pytest.fixture
def test_config(temp_dir):
    """Create a test configuration."""
    config = Config()
    # Override paths to use temp directory
    config.analysis.output_dir = str(temp_dir / "output")
    config.analysis.temp_dir = str(temp_dir / "temp")
    config.analysis.apk_extract_dir = str(temp_dir / "apk_extract")
    config.analysis.apk_smali_dir = str(temp_dir / "apk_smali")
    config.analysis.cache_dir = str(temp_dir / "cache")
    config.ghidra.project_dir = str(temp_dir / "ghidra_projects")
    return config


@pytest.fixture
def sample_apk_path():
    """Return path to sample APK for testing (if available)."""
    # This would point to a test APK in the tests directory
    test_apk = Path(__file__).parent / "fixtures" / "sample.apk"
    if test_apk.exists():
        return str(test_apk)
    return None


@pytest.fixture
def sample_binary_path():
    """Return path to sample binary for testing (if available)."""
    test_binary = Path(__file__).parent / "fixtures" / "sample.so"
    if test_binary.exists():
        return str(test_binary)
    return None


@pytest.fixture
def mock_ghidra_output():
    """Mock Ghidra analysis output."""
    return {
        "functions": [
            {
                "name": "vulnerable_function",
                "address": "0x1000",
                "parameters": {
                    "input": {"data_type": "char *"}
                },
                "local_variables": {
                    "buffer": {"type": "char[64]"}
                },
                "calls": [
                    {
                        "target": "strcpy",
                        "address": "0x1010"
                    }
                ],
                "disassembly": [
                    {"address": "0x1000", "mnemonic": "push", "operands": ["rbp"]},
                    {"address": "0x1001", "mnemonic": "mov", "operands": ["rbp", "rsp"]},
                ],
                "pcode_ops": []
            }
        ],
        "strings": [
            {"string": "password=secret", "address": "0x2000"}
        ]
    }
