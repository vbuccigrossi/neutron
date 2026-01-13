"""
Analysis pipeline orchestration.

Coordinates Ghidra analysis, binary analysis, and result collection.
"""

from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field

from neutron.core.config import Config
from neutron.core.logger import get_logger
from neutron.analysis.ghidra_analyzer import GhidraAnalyzer, GhidraAnalysisResult
from neutron.analysis.solver import BinaryAnalyzer, DexAnalyzer, AnalysisResult
from neutron.detection.loader import DetectionModuleLoader
from neutron.detection.base import Finding

logger = get_logger(__name__)


@dataclass
class PipelineResult:
    """Combined result from full pipeline."""
    findings: List[Finding] = field(default_factory=list)
    binary_results: List[AnalysisResult] = field(default_factory=list)
    dex_results: List[AnalysisResult] = field(default_factory=list)
    success: bool = True
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        all_files = []
        for result in self.binary_results + self.dex_results:
            all_files.append(result.binary_path)

        return {
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total_findings": len(self.findings),
                "analyzed_files": all_files,
                "binaries_analyzed": len(self.binary_results),
                "dex_files_analyzed": len(self.dex_results),
            },
            "success": self.success,
            "errors": self.errors if self.errors else None,
        }


class AnalysisPipeline:
    """
    Main analysis pipeline.

    Orchestrates all analysis components and collects results.
    """

    def __init__(self, config: Config):
        """
        Initialize analysis pipeline.

        Args:
            config: Configuration object
        """
        self.config = config
        self.ghidra_analyzer = GhidraAnalyzer(config.ghidra)

        # Load detection modules
        self.module_loader = DetectionModuleLoader(
            config.analysis.modules_dir
        )
        self.module_loader.load_modules(
            enabled_modules=config.analysis.enabled_modules,
            disabled_modules=config.analysis.disabled_modules
        )

        self.binary_analyzer = BinaryAnalyzer(self.module_loader)
        self.dex_analyzer = DexAnalyzer()

        logger.info("Analysis pipeline initialized")

    def analyze_binary(
        self,
        binary_path: str,
        options: Optional[Dict[str, Any]] = None
    ) -> PipelineResult:
        """
        Analyze a single binary file.

        Args:
            binary_path: Path to binary (.so, .elf, etc.)
            options: Additional analysis options

        Returns:
            PipelineResult with findings
        """
        options = options or self._get_default_options()
        result = PipelineResult()

        binary_path = Path(binary_path).resolve()
        if not binary_path.exists():
            error = f"Binary not found: {binary_path}"
            logger.error(error)
            result.success = False
            result.errors.append(error)
            return result

        logger.info(f"Starting binary analysis: {binary_path}")

        try:
            # Step 1: Ghidra analysis
            logger.info("Running Ghidra analysis...")
            ghidra_result = self.ghidra_analyzer.analyze_binary(str(binary_path))

            if not ghidra_result.success:
                error = f"Ghidra analysis failed: {ghidra_result.error}"
                logger.error(error)
                result.errors.append(error)
                # Continue with empty data rather than failing completely
                ghidra_data = {"functions": [], "strings": []}
            else:
                ghidra_data = {
                    "functions": ghidra_result.functions,
                    "strings": ghidra_result.strings
                }

            # Step 2: Vulnerability detection
            logger.info("Running vulnerability detection...")
            analysis_result = self.binary_analyzer.analyze_binary(
                ghidra_data,
                str(binary_path),
                options
            )

            result.binary_results.append(analysis_result)
            result.findings.extend(analysis_result.findings)

            if not analysis_result.success and analysis_result.error:
                result.errors.append(analysis_result.error)

        except Exception as e:
            error = f"Binary analysis failed: {e}"
            logger.error(error, exc_info=True)
            result.success = False
            result.errors.append(error)

        # Apply filters
        result.findings = self._filter_findings(result.findings, options)

        logger.info(
            f"Binary analysis complete: {len(result.findings)} findings"
        )
        return result

    def analyze_apk(
        self,
        apk_path: str,
        options: Optional[Dict[str, Any]] = None
    ) -> PipelineResult:
        """
        Analyze an APK file (native libraries + DEX files).

        Args:
            apk_path: Path to APK file
            options: Additional analysis options

        Returns:
            PipelineResult with findings
        """
        import zipfile
        import shutil

        options = options or self._get_default_options()
        result = PipelineResult()

        apk_path = Path(apk_path).resolve()
        if not apk_path.exists():
            error = f"APK not found: {apk_path}"
            logger.error(error)
            result.success = False
            result.errors.append(error)
            return result

        logger.info(f"Starting APK analysis: {apk_path}")

        # Extract APK
        extract_dir = Path(self.config.analysis.apk_extract_dir)
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            # Clean and extract
            shutil.rmtree(extract_dir, ignore_errors=True)
            extract_dir.mkdir(parents=True, exist_ok=True)

            logger.info(f"Extracting APK to: {extract_dir}")
            with zipfile.ZipFile(apk_path, 'r') as zip_ref:
                zip_ref.extractall(extract_dir)

            # Find .so and .dex files
            so_files = list(extract_dir.rglob("*.so"))
            dex_files = list(extract_dir.rglob("*.dex"))

            logger.info(
                f"Found {len(so_files)} native libraries "
                f"and {len(dex_files)} DEX files"
            )

            # Analyze native libraries
            for so_file in so_files:
                logger.info(f"Analyzing native library: {so_file.name}")
                try:
                    binary_result = self.analyze_binary(str(so_file), options)
                    result.binary_results.extend(binary_result.binary_results)
                    result.findings.extend(binary_result.findings)
                    result.errors.extend(binary_result.errors)
                except Exception as e:
                    error = f"Failed to analyze {so_file.name}: {e}"
                    logger.error(error, exc_info=True)
                    result.errors.append(error)

            # Analyze DEX files
            for dex_file in dex_files:
                logger.info(f"Analyzing DEX file: {dex_file.name}")
                try:
                    dex_result = self.dex_analyzer.analyze_dex(
                        str(dex_file), options
                    )
                    result.dex_results.append(dex_result)
                    result.findings.extend(dex_result.findings)

                    if not dex_result.success and dex_result.error:
                        result.errors.append(dex_result.error)
                except Exception as e:
                    error = f"Failed to analyze {dex_file.name}: {e}"
                    logger.error(error, exc_info=True)
                    result.errors.append(error)

            # Analyze Smali code (optional, enabled by default)
            if options.get("analyze_smali", True):
                logger.info("Analyzing Smali code...")
                try:
                    from neutron.analysis.smali import SmaliAnalyzer

                    smali_analyzer = SmaliAnalyzer(apk_path)
                    smali_findings = smali_analyzer.analyze()
                    result.findings.extend(smali_findings)

                    logger.info(f"Smali analysis found {len(smali_findings)} issues")
                except Exception as e:
                    error = f"Smali analysis failed: {e}"
                    logger.warning(error, exc_info=True)
                    result.errors.append(error)

        except zipfile.BadZipFile:
            error = f"Invalid APK file: {apk_path}"
            logger.error(error)
            result.success = False
            result.errors.append(error)
        except Exception as e:
            error = f"APK extraction failed: {e}"
            logger.error(error, exc_info=True)
            result.success = False
            result.errors.append(error)

        # Apply filters
        result.findings = self._filter_findings(result.findings, options)

        logger.info(
            f"APK analysis complete: {len(result.findings)} findings "
            f"from {len(so_files)} libraries and {len(dex_files)} DEX files"
        )
        return result

    def analyze_rop_gadgets(
        self,
        binary_path: str,
        options: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Analyze binary for ROP gadgets.

        Args:
            binary_path: Path to binary file
            options: Analysis options

        Returns:
            List of ROP gadget dictionaries
        """
        from post_analysis.rop_gadget_finder import RopGadgetFinder

        binary_path = Path(binary_path).resolve()
        if not binary_path.exists():
            logger.error(f"Binary not found: {binary_path}")
            return []

        logger.info(f"Analyzing ROP gadgets in: {binary_path}")

        try:
            finder = RopGadgetFinder(str(binary_path))
            all_gadgets = finder.find_gadgets()

            # Filter gadgets based on options
            min_quality = options.get("min_gadget_quality", 5) if options else 5
            filtered_gadgets = finder.filter_gadgets(all_gadgets, min_quality=min_quality)

            # Analyze gadgets for common patterns
            analysis = finder.analyze_gadgets(filtered_gadgets)

            logger.info(
                f"Found {len(filtered_gadgets)} high-quality ROP gadgets "
                f"(filtered from {len(all_gadgets)} total)"
            )

            return filtered_gadgets

        except Exception as e:
            logger.error(f"ROP gadget analysis failed: {e}", exc_info=True)
            return []

    def _filter_findings(
        self,
        findings: List[Finding],
        options: Dict[str, Any]
    ) -> List[Finding]:
        """
        Filter findings based on options.

        Args:
            findings: List of findings
            options: Filter options

        Returns:
            Filtered findings
        """
        from neutron.detection.base import Severity

        filtered = findings

        # Filter by minimum severity
        min_severity = options.get("min_severity") or self.config.analysis.min_severity
        if min_severity:
            try:
                min_sev = Severity(min_severity)
                filtered = [f for f in filtered if f.severity >= min_sev]
                logger.debug(
                    f"Filtered to {len(filtered)} findings "
                    f"with severity >= {min_severity}"
                )
            except ValueError:
                logger.warning(f"Invalid severity level: {min_severity}")

        # Limit number of findings
        max_findings = options.get("max_findings", self.config.analysis.max_findings)
        if max_findings and len(filtered) > max_findings:
            logger.warning(
                f"Limiting findings from {len(filtered)} to {max_findings}"
            )
            filtered = filtered[:max_findings]

        return filtered

    def _get_default_options(self) -> Dict[str, Any]:
        """Get default analysis options from config."""
        return {
            "verbose": self.config.analysis.verbose,
            "graph": self.config.analysis.enable_graph_generation,
            "source": None,
            "symbols": None,
            "min_severity": self.config.analysis.min_severity,
        }

    def get_module_info(self) -> List[Dict[str, str]]:
        """
        Get information about loaded detection modules.

        Returns:
            List of module information
        """
        return self.module_loader.list_modules()
