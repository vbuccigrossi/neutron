"""Detection modules for vulnerability analysis."""

from neutron.detection.base import DetectionModule, ModuleMetadata, Finding, Severity
from neutron.detection.loader import DetectionModuleLoader
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer,
    PatternMatcher,
    BenignPatternDetector,
    calculate_confidence,
    analyze_context,
)

__all__ = [
    "DetectionModule",
    "ModuleMetadata",
    "Finding",
    "Severity",
    "DetectionModuleLoader",
    # Helper utilities
    "ConfidenceCalculator",
    "ConfidenceIndicator",
    "ContextAnalyzer",
    "PatternMatcher",
    "BenignPatternDetector",
    "calculate_confidence",
    "analyze_context",
]
