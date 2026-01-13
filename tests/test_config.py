"""Tests for configuration management."""

import pytest
from pathlib import Path
from neutron.core.config import Config, GhidraConfig, AndroidConfig, AnalysisConfig


class TestConfig:
    """Test configuration loading and management."""

    def test_default_config_creation(self):
        """Test creating default configuration."""
        config = Config()
        assert config is not None
        assert config.ghidra is not None
        assert config.android is not None
        assert config.analysis is not None

    def test_ghidra_config_defaults(self):
        """Test Ghidra configuration defaults."""
        ghidra = GhidraConfig()
        assert ghidra.timeout == 300
        assert ghidra.project_dir == "/tmp/neutron_ghidra_projects"
        assert "analyzeHeadless" in ghidra.analyze_headless

    def test_android_config_defaults(self):
        """Test Android configuration defaults."""
        android = AndroidConfig()
        assert android.adb == "adb"
        assert android.avd_name == "neutron_test_avd"
        assert android.emulator_timeout == 300

    def test_analysis_config_defaults(self):
        """Test analysis configuration defaults."""
        analysis = AnalysisConfig()
        assert analysis.max_findings == 1000
        assert analysis.parallel_analysis is True
        assert analysis.cache_results is True

    def test_config_to_dict(self):
        """Test configuration export to dictionary."""
        config = Config()
        config_dict = config.to_dict()
        assert 'ghidra' in config_dict
        assert 'android' in config_dict
        assert 'analysis' in config_dict
        assert 'frida' in config_dict
        assert 'mitm' in config_dict
        assert 'logging' in config_dict

    def test_create_output_directories(self, temp_dir):
        """Test creating output directories."""
        config = Config()
        config.analysis.output_dir = str(temp_dir / "output")
        config.analysis.temp_dir = str(temp_dir / "temp")
        config.analysis.cache_dir = str(temp_dir / "cache")

        config.create_output_directories()

        assert (temp_dir / "output").exists()
        assert (temp_dir / "temp").exists()
        assert (temp_dir / "cache").exists()

    def test_config_save_and_load(self, temp_dir):
        """Test saving and loading configuration."""
        config_file = temp_dir / "test_config.yaml"

        # Create and save config
        config1 = Config()
        config1.analysis.max_findings = 500
        config1.save(str(config_file))

        assert config_file.exists()

        # Load config
        config2 = Config(str(config_file))
        assert config2.analysis.max_findings == 500
