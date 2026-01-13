"""
Binary analysis with constraint solving.

Performs vulnerability detection using Z3 constraint solver and
detection modules.
"""

from typing import Dict, Any, List, Optional
from z3 import Solver
from dataclasses import dataclass

from neutron.core.logger import get_logger
from neutron.detection.base import Finding
from neutron.detection.loader import DetectionModuleLoader

logger = get_logger(__name__)


@dataclass
class AnalysisResult:
    """Result from binary analysis."""
    findings: List[Finding]
    functions_analyzed: int
    modules_used: List[str]
    success: bool
    error: Optional[str] = None
    binary_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary format."""
        return {
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total_findings": len(self.findings),
                "functions_analyzed": self.functions_analyzed,
                "modules_used": self.modules_used,
                "analyzed_files": [self.binary_path],
            },
            "success": self.success,
            "error": self.error,
        }


class BinaryAnalyzer:
    """
    Analyzes binaries for vulnerabilities using detection modules.

    Coordinates between Ghidra output, Z3 solver, and detection modules.
    """

    def __init__(self, module_loader: DetectionModuleLoader):
        """
        Initialize binary analyzer.

        Args:
            module_loader: Loaded detection modules
        """
        self.module_loader = module_loader
        self.modules = module_loader.get_enabled_modules()
        logger.info(f"Binary analyzer initialized with {len(self.modules)} modules")

    def analyze_binary(
        self,
        ghidra_data: Dict[str, Any],
        binary_path: str,
        options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        Analyze binary using detection modules.

        Args:
            ghidra_data: Decompiled data from Ghidra
            binary_path: Path to binary file
            options: Analysis options

        Returns:
            AnalysisResult with findings
        """
        options = options or {}
        options["binary_path"] = binary_path

        functions = ghidra_data.get("functions", [])
        if not functions:
            logger.warning(f"No functions found in Ghidra data for {binary_path}")
            return AnalysisResult(
                findings=[],
                functions_analyzed=0,
                modules_used=[],
                success=True,
                binary_path=binary_path
            )

        logger.info(f"Analyzing {len(functions)} functions from {binary_path}")

        all_findings: List[Finding] = []
        modules_used = set()

        # Add strings to options for detection modules
        strings_available = False
        if not options.get("strings"):
            options["strings"] = ghidra_data.get("strings", [])
            strings_available = True

        # Analyze each function
        for idx, func in enumerate(functions):
            func_name = func.get("name", f"func_{idx}")

            try:
                findings = self._analyze_function(func, options)

                if findings:
                    all_findings.extend(findings)
                    logger.debug(
                        f"Function {func_name}: found {len(findings)} issues"
                    )

                # Only include strings once for first function
                if strings_available and idx == 0:
                    options["strings"] = []
                    strings_available = False

            except Exception as e:
                logger.error(
                    f"Error analyzing function {func_name}: {e}",
                    exc_info=True
                )
                continue

        # Track which modules found issues
        for finding in all_findings:
            modules_used.add(finding.vulnerability)

        # Sort findings by severity
        all_findings.sort(key=lambda f: f.severity, reverse=True)

        logger.info(
            f"Analysis complete: {len(all_findings)} findings "
            f"from {len(functions)} functions"
        )

        return AnalysisResult(
            findings=all_findings,
            functions_analyzed=len(functions),
            modules_used=list(modules_used),
            success=True,
            binary_path=binary_path
        )

    def _analyze_function(
        self,
        func_data: Dict[str, Any],
        options: Dict[str, Any]
    ) -> List[Finding]:
        """
        Analyze a single function with all detection modules.

        Args:
            func_data: Function data from Ghidra
            options: Analysis options

        Returns:
            List of findings for this function
        """
        solver = Solver()
        findings: List[Finding] = []

        # Phase 1: Gather constraints from all modules
        for module in self.modules:
            try:
                module.gather_constraints(solver, func_data, options)
            except Exception as e:
                logger.error(
                    f"Error in {module.metadata.name}.gather_constraints: {e}",
                    exc_info=True
                )

        # Phase 2: Check feasibility with each module
        for module in self.modules:
            try:
                module_findings = module.check_feasibility(
                    solver, func_data, options
                )
                findings.extend(module_findings)
            except Exception as e:
                logger.error(
                    f"Error in {module.metadata.name}.check_feasibility: {e}",
                    exc_info=True
                )

        return findings


class DexAnalyzer:
    """
    Analyzes Android DEX files for vulnerabilities.

    Performs pattern-based analysis on Dalvik bytecode.
    """

    def analyze_dex(
        self,
        dex_path: str,
        options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        Analyze DEX file for vulnerabilities.

        Args:
            dex_path: Path to .dex file
            options: Analysis options

        Returns:
            AnalysisResult with findings
        """
        import subprocess
        import os
        import shutil
        from neutron.detection.base import Finding, Severity

        options = options or {}
        findings: List[Finding] = []

        logger.info(f"Analyzing DEX file: {dex_path}")

        try:
            # Convert .dex to .jar
            jar_path = "temp.jar"
            extract_dir = "temp_extract"

            result = subprocess.run(
                ["d2j-dex2jar", dex_path, "-o", jar_path],
                check=True,
                capture_output=True,
                text=True,
                timeout=60
            )

            # Extract JAR
            shutil.rmtree(extract_dir, ignore_errors=True)
            os.makedirs(extract_dir, exist_ok=True)

            subprocess.run(
                ["unzip", "-o", jar_path, "-d", extract_dir],
                check=True,
                capture_output=True,
                text=True,
                timeout=30
            )

            # Analyze .class files
            class_count = 0
            for root, _, files in os.walk(extract_dir):
                for file in files:
                    if file.endswith(".class"):
                        class_count += 1
                        class_path = os.path.join(root, file)
                        findings.extend(
                            self._analyze_class_file(class_path, dex_path)
                        )

            # Cleanup
            if os.path.exists(jar_path):
                os.remove(jar_path)
            if os.path.exists(extract_dir):
                shutil.rmtree(extract_dir, ignore_errors=True)

            logger.info(
                f"DEX analysis complete: {len(findings)} findings "
                f"from {class_count} classes"
            )

            return AnalysisResult(
                findings=findings,
                functions_analyzed=class_count,
                modules_used=["dex_analyzer"],
                success=True,
                binary_path=dex_path
            )

        except subprocess.TimeoutExpired:
            logger.error("DEX analysis timed out")
            return AnalysisResult(
                findings=[],
                functions_analyzed=0,
                modules_used=[],
                success=False,
                error="Analysis timed out",
                binary_path=dex_path
            )
        except subprocess.CalledProcessError as e:
            logger.error(f"DEX conversion failed: {e.stderr}")
            return AnalysisResult(
                findings=[],
                functions_analyzed=0,
                modules_used=[],
                success=False,
                error=f"Conversion failed: {e.stderr}",
                binary_path=dex_path
            )
        except Exception as e:
            logger.error(f"DEX analysis failed: {e}", exc_info=True)
            return AnalysisResult(
                findings=[],
                functions_analyzed=0,
                modules_used=[],
                success=False,
                error=str(e),
                binary_path=dex_path
            )

    def _analyze_class_file(
        self,
        class_path: str,
        dex_path: str
    ) -> List[Finding]:
        """
        Analyze a single .class file.

        Args:
            class_path: Path to .class file
            dex_path: Original DEX path

        Returns:
            List of findings
        """
        from neutron.detection.base import Finding, Severity

        findings: List[Finding] = []

        try:
            with open(class_path, "rb") as f:
                content = f.read()
                class_name = os.path.basename(class_path)

                # Pattern-based detection
                patterns = {
                    b"Base64": ("HardcodedSecrets", Severity.MEDIUM,
                               "Potential Base64 usage detected"),
                    b"android/content/SharedPreferences": (
                        "InsecureDataStorage", Severity.MEDIUM,
                        "Use of SharedPreferences - check for sensitive data"
                    ),
                    b"http:": ("InsecureCommunication", Severity.HIGH,
                              "Potential insecure HTTP usage"),
                    b"ECB": ("WeakCryptography", Severity.MEDIUM,
                            "Weak ECB mode cryptography detected"),
                    b"Debug.isDebuggerConnected": ("AntiTampering", Severity.LOW,
                                                   "Debugger detection found"),
                    b"android/util/Log": ("InsecureLogging", Severity.MEDIUM,
                                         "Potential insecure logging"),
                    b"android/database/sqlite": ("InjectionFlaws", Severity.HIGH,
                                                 "SQL usage - check for injection risks"),
                    b"WebView": ("InsecureAPIs", Severity.MEDIUM,
                                "WebView usage detected"),
                }

                for pattern, (vuln, severity, msg) in patterns.items():
                    if pattern in content:
                        findings.append(Finding(
                            vulnerability=vuln,
                            severity=severity,
                            message=f"{msg} in {class_name}",
                            function=class_name,
                            address="-",
                            file=dex_path
                        ))

        except Exception as e:
            logger.debug(f"Error analyzing {class_path}: {e}")

        return findings
