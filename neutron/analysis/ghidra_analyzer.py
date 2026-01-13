"""
Ghidra integration for binary analysis.

Provides a clean interface to Ghidra headless analyzer with proper
error handling, logging, and result caching.
"""

import os
import json
import uuid
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass

from neutron.core.logger import get_logger
from neutron.core.config import GhidraConfig

logger = get_logger(__name__)


@dataclass
class GhidraAnalysisResult:
    """Result from Ghidra analysis."""
    functions: list
    strings: list
    success: bool
    error: Optional[str] = None
    binary_path: str = ""


class GhidraError(Exception):
    """Exception raised for Ghidra-related errors."""
    pass


class GhidraAnalyzer:
    """
    Wrapper for Ghidra headless analysis.

    Handles running Ghidra scripts, parsing results, and error handling.
    """

    def __init__(self, config: GhidraConfig):
        """
        Initialize Ghidra analyzer.

        Args:
            config: Ghidra configuration object
        """
        self.config = config
        self._validate_config()

    def _validate_config(self):
        """Validate Ghidra configuration."""
        analyze_headless = Path(self.config.analyze_headless)

        if not analyze_headless.exists():
            raise GhidraError(
                f"Ghidra analyzeHeadless not found at: {analyze_headless}\n"
                f"Please check your Ghidra installation path in configuration."
            )

        if not os.access(analyze_headless, os.X_OK):
            raise GhidraError(
                f"Ghidra analyzeHeadless is not executable: {analyze_headless}"
            )

        scripts_dir = Path(self.config.scripts_dir)
        export_script = scripts_dir / "ExportFunctionsJsonBeastMode.py"

        if not export_script.exists():
            raise GhidraError(
                f"Required Ghidra script not found: {export_script}\n"
                f"Please ensure ExportFunctionsJsonBeastMode.py exists in {scripts_dir}"
            )

    def analyze_binary(
        self,
        binary_path: str,
        output_file: Optional[str] = None
    ) -> GhidraAnalysisResult:
        """
        Analyze a binary file with Ghidra.

        Args:
            binary_path: Path to binary file to analyze
            output_file: Optional path to save JSON output

        Returns:
            GhidraAnalysisResult containing analysis data

        Raises:
            GhidraError: If analysis fails
            FileNotFoundError: If binary doesn't exist
        """
        binary_path = Path(binary_path).resolve()

        if not binary_path.exists():
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        if not binary_path.is_file():
            raise GhidraError(f"Path is not a file: {binary_path}")

        logger.info(f"Starting Ghidra analysis of: {binary_path}")

        try:
            # Create unique project and output paths
            unique_id = uuid.uuid4().hex[:8]
            project_dir = Path(self.config.project_dir)
            project_dir.mkdir(parents=True, exist_ok=True)

            project_name = f"neutron_{unique_id}"
            json_output = output_file or str(
                Path(tempfile.gettempdir()) / f"neutron_functions_{unique_id}.json"
            )

            # Run Ghidra headless analysis
            result = self._run_ghidra(
                binary_path=str(binary_path),
                project_dir=str(project_dir),
                project_name=project_name,
                output_json=json_output
            )

            if not result:
                return GhidraAnalysisResult(
                    functions=[],
                    strings=[],
                    success=False,
                    error="Ghidra analysis failed",
                    binary_path=str(binary_path)
                )

            # Parse results
            analysis_data = self._parse_results(json_output, binary_path)

            # Clean up temporary files
            if not output_file:
                Path(json_output).unlink(missing_ok=True)

            logger.info(
                f"Ghidra analysis complete: {len(analysis_data.functions)} functions, "
                f"{len(analysis_data.strings)} strings"
            )

            return analysis_data

        except Exception as e:
            logger.error(f"Ghidra analysis failed: {e}", exc_info=True)
            return GhidraAnalysisResult(
                functions=[],
                strings=[],
                success=False,
                error=str(e),
                binary_path=str(binary_path)
            )

    def _run_ghidra(
        self,
        binary_path: str,
        project_dir: str,
        project_name: str,
        output_json: str
    ) -> bool:
        """
        Execute Ghidra headless analyzer.

        Args:
            binary_path: Path to binary
            project_dir: Ghidra project directory
            project_name: Project name
            output_json: Path to output JSON file

        Returns:
            True if successful, False otherwise
        """
        script_path = Path(self.config.scripts_dir) / "ExportFunctionsJsonBeastMode.py"

        cmd = [
            self.config.analyze_headless,
            project_dir,
            project_name,
            "-import", binary_path,
            "-postScript", str(script_path),
            "-deleteProject",
            "-scriptlog", str(Path(tempfile.gettempdir()) / "ghidra_script.log")
        ]

        logger.debug(f"Running Ghidra command: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.config.timeout,
                text=True,
                check=False
            )

            # Check if output file was created
            default_output = "/tmp/neutron_functions.json"
            if Path(default_output).exists():
                # Move to desired location
                Path(default_output).rename(output_json)
                return True

            logger.error(f"Ghidra stderr: {result.stderr}")
            logger.debug(f"Ghidra stdout: {result.stdout}")

            if result.returncode != 0:
                logger.warning(
                    f"Ghidra returned non-zero exit code: {result.returncode}"
                )

            # Sometimes Ghidra succeeds even with non-zero return code
            return Path(output_json).exists()

        except subprocess.TimeoutExpired:
            logger.error(
                f"Ghidra analysis timed out after {self.config.timeout} seconds"
            )
            return False

        except Exception as e:
            logger.error(f"Error running Ghidra: {e}", exc_info=True)
            return False

    def _parse_results(
        self,
        json_path: str,
        binary_path: Path
    ) -> GhidraAnalysisResult:
        """
        Parse Ghidra JSON output.

        Args:
            json_path: Path to Ghidra JSON output
            binary_path: Original binary path

        Returns:
            Parsed analysis result
        """
        try:
            with open(json_path, 'r') as f:
                data = json.load(f)

            functions = data.get("functions", [])
            strings = data.get("strings", [])

            # Extract strings from binary if not in Ghidra output
            if not strings:
                strings = self._extract_strings(binary_path)

            return GhidraAnalysisResult(
                functions=functions,
                strings=strings,
                success=True,
                binary_path=str(binary_path)
            )

        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Ghidra JSON output: {e}")
            return GhidraAnalysisResult(
                functions=[],
                strings=[],
                success=False,
                error=f"JSON parse error: {e}",
                binary_path=str(binary_path)
            )

        except Exception as e:
            logger.error(f"Error parsing Ghidra results: {e}", exc_info=True)
            return GhidraAnalysisResult(
                functions=[],
                strings=[],
                success=False,
                error=str(e),
                binary_path=str(binary_path)
            )

    def _extract_strings(self, binary_path: Path) -> list:
        """
        Extract strings from binary using 'strings' command.

        Args:
            binary_path: Path to binary

        Returns:
            List of string dictionaries
        """
        try:
            result = subprocess.run(
                ["strings", str(binary_path)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30
            )

            strings = result.stdout.splitlines()
            # Filter: minimum length 4, unique entries
            unique_strings = sorted(set(s for s in strings if len(s) >= 4))

            return [
                {"string": s, "address": "-"}
                for s in unique_strings
            ]

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.warning(f"Failed to extract strings: {e}")
            return []

        except FileNotFoundError:
            logger.warning("'strings' command not found, skipping string extraction")
            return []
