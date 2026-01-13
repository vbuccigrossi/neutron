"""Tests for analysis pipeline."""

import pytest
from unittest.mock import Mock, patch, MagicMock
from neutron.analysis.pipeline import AnalysisPipeline, PipelineResult
from neutron.detection.base import Finding, Severity


class TestAnalysisPipeline:
    """Test the analysis pipeline."""

    def test_pipeline_initialization(self, test_config):
        """Test pipeline initializes correctly."""
        with patch('neutron.analysis.pipeline.DetectionModuleLoader'):
            pipeline = AnalysisPipeline(test_config)
            assert pipeline is not None
            assert pipeline.config == test_config

    def test_pipeline_result_to_dict(self):
        """Test PipelineResult serialization."""
        finding = Finding(
            vulnerability="BufferOverflow",
            severity=Severity.HIGH,
            message="Test finding",
            function="test_func",
            address="0x1000",
            file="/path/to/binary"
        )

        result = PipelineResult(
            findings=[finding],
            success=True
        )

        result_dict = result.to_dict()

        assert "findings" in result_dict
        assert "summary" in result_dict
        assert result_dict["summary"]["total_findings"] == 1
        assert result_dict["success"] is True

    @patch('neutron.analysis.pipeline.GhidraAnalyzer')
    @patch('neutron.analysis.pipeline.DetectionModuleLoader')
    def test_analyze_binary_not_found(
        self,
        mock_loader,
        mock_ghidra,
        test_config
    ):
        """Test analyzing non-existent binary."""
        pipeline = AnalysisPipeline(test_config)
        result = pipeline.analyze_binary("/nonexistent/file.so")

        assert result.success is False
        assert len(result.errors) > 0
        assert "not found" in result.errors[0].lower()

    @patch('neutron.analysis.pipeline.GhidraAnalyzer')
    @patch('neutron.analysis.pipeline.DetectionModuleLoader')
    @patch('neutron.analysis.pipeline.BinaryAnalyzer')
    def test_analyze_binary_success(
        self,
        mock_binary_analyzer,
        mock_loader,
        mock_ghidra,
        test_config,
        temp_dir
    ):
        """Test successful binary analysis."""
        # Create a dummy binary file
        test_binary = temp_dir / "test.so"
        test_binary.write_bytes(b"\\x7fELF")

        # Mock Ghidra analyzer
        mock_ghidra_instance = Mock()
        mock_ghidra_result = Mock()
        mock_ghidra_result.success = True
        mock_ghidra_result.functions = []
        mock_ghidra_result.strings = []
        mock_ghidra_instance.analyze_binary.return_value = mock_ghidra_result
        mock_ghidra.return_value = mock_ghidra_instance

        # Mock binary analyzer
        mock_analysis_result = Mock()
        mock_analysis_result.findings = []
        mock_analysis_result.success = True
        mock_analysis_result.error = None
        mock_binary_analyzer_instance = Mock()
        mock_binary_analyzer_instance.analyze_binary.return_value = mock_analysis_result
        mock_binary_analyzer.return_value = mock_binary_analyzer_instance

        # Mock loader
        mock_loader_instance = Mock()
        mock_loader_instance.get_enabled_modules.return_value = []
        mock_loader.return_value = mock_loader_instance

        pipeline = AnalysisPipeline(test_config)
        result = pipeline.analyze_binary(str(test_binary))

        assert result.success is True
        assert len(result.errors) == 0

    def test_filter_findings_by_severity(self, test_config):
        """Test filtering findings by severity."""
        with patch('neutron.analysis.pipeline.DetectionModuleLoader'):
            pipeline = AnalysisPipeline(test_config)

            findings = [
                Finding(
                    vulnerability="Test",
                    severity=Severity.CRITICAL,
                    message="Critical",
                    function="f1",
                    address="0x1",
                    file="test"
                ),
                Finding(
                    vulnerability="Test",
                    severity=Severity.LOW,
                    message="Low",
                    function="f2",
                    address="0x2",
                    file="test"
                ),
                Finding(
                    vulnerability="Test",
                    severity=Severity.HIGH,
                    message="High",
                    function="f3",
                    address="0x3",
                    file="test"
                ),
            ]

            options = {"min_severity": "HIGH"}
            filtered = pipeline._filter_findings(findings, options)

            assert len(filtered) == 2  # CRITICAL and HIGH only
            assert all(f.severity >= Severity.HIGH for f in filtered)

    def test_get_default_options(self, test_config):
        """Test getting default options from config."""
        with patch('neutron.analysis.pipeline.DetectionModuleLoader'):
            pipeline = AnalysisPipeline(test_config)
            options = pipeline._get_default_options()

            assert "verbose" in options
            assert "graph" in options
            assert "min_severity" in options
