"""
Reporter class for managing output.

Handles saving and displaying analysis results in multiple formats.
"""

from typing import Dict, Any, Optional
from pathlib import Path

from neutron.core.logger import get_logger
from neutron.reporting.formatters import (
    JSONFormatter,
    ConsoleFormatter,
    HTMLFormatter,
)

logger = get_logger(__name__)


class Reporter:
    """
    Manages output and reporting of analysis results.

    Supports multiple output formats and destinations.
    """

    def __init__(self, output_dir: Optional[str] = None):
        """
        Initialize reporter.

        Args:
            output_dir: Directory for output files
        """
        self.output_dir = Path(output_dir) if output_dir else Path("./neutron_output")
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.json_formatter = JSONFormatter(pretty=True)
        self.console_formatter = ConsoleFormatter()
        self.html_formatter = HTMLFormatter()

    def report(
        self,
        result: Dict[str, Any],
        formats: Optional[list] = None,
        output_prefix: str = "analysis"
    ):
        """
        Generate reports in specified formats.

        Args:
            result: Analysis result dictionary
            formats: List of formats ('json', 'html', 'console'). Default: ['console', 'json']
            output_prefix: Prefix for output files
        """
        formats = formats or ["console", "json"]

        logger.info(f"Generating reports in formats: {formats}")

        for fmt in formats:
            try:
                if fmt == "console":
                    self.console_formatter.print_result(result)
                elif fmt == "json":
                    output_path = self.output_dir / f"{output_prefix}.json"
                    self.json_formatter.save(result, str(output_path))
                    logger.info(f"JSON report saved to: {output_path}")
                elif fmt == "html":
                    output_path = self.output_dir / f"{output_prefix}.html"
                    self.html_formatter.save(result, str(output_path))
                    logger.info(f"HTML report saved to: {output_path}")
                else:
                    logger.warning(f"Unknown format: {fmt}")
            except Exception as e:
                logger.error(f"Error generating {fmt} report: {e}", exc_info=True)

    def save_json(self, result: Dict[str, Any], output_path: str):
        """
        Save result as JSON.

        Args:
            result: Analysis result
            output_path: Output file path
        """
        self.json_formatter.save(result, output_path)
        logger.info(f"JSON saved to: {output_path}")

    def save_html(self, result: Dict[str, Any], output_path: str):
        """
        Save result as HTML.

        Args:
            result: Analysis result
            output_path: Output file path
        """
        self.html_formatter.save(result, output_path)
        logger.info(f"HTML saved to: {output_path}")

    def print_console(self, result: Dict[str, Any]):
        """
        Print result to console.

        Args:
            result: Analysis result
        """
        self.console_formatter.print_result(result)
