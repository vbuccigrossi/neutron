"""
Dynamic Analysis Orchestrator

Coordinates emulator, Frida, and MITM proxy for comprehensive runtime analysis.
"""

import re
import time
from typing import List, Dict, Any, Optional
from pathlib import Path

from neutron.core.logger import get_logger
from neutron.detection.base import Finding, Severity
from neutron.dynamic.emulator import EmulatorManager
from neutron.dynamic.frida_hooks import FridaHooker
from neutron.dynamic.mitm_proxy import MITMProxyManager

logger = get_logger(__name__)


class DynamicAnalyzer:
    """
    Orchestrates complete dynamic analysis of Android APKs.

    Manages:
    - Emulator lifecycle
    - APK installation and launch
    - Frida instrumentation
    - MITM proxy for network traffic
    - Logcat analysis
    """

    # Sensitive data patterns for logcat
    SENSITIVE_PATTERNS = r"(?i)(password|key|token|secret)\s*[:=]\s*([^\s"']{6,})"
    
    # Noise filters for false positives
    NOISE_FILTERS = ["arg:", "args:", "Events", "##", "bash", "data="]

    def __init__(self, apk_path: str, avd_name: str = "test_avd"):
        """
        Initialize dynamic analyzer.

        Args:
            apk_path: Path to APK file
            avd_name: Android Virtual Device name
        """
        self.apk_path = Path(apk_path)
        self.avd_name = avd_name
        self.emulator = EmulatorManager(avd_name)
        self.findings: List[Finding] = []

    def analyze(self, 
                duration: int = 30,
                enable_frida: bool = True,
                enable_mitm: bool = True,
                user_interaction: bool = False) -> List[Finding]:
        """
        Perform complete dynamic analysis.

        Args:
            duration: Analysis duration in seconds
            enable_frida: Enable Frida hooking
            enable_mitm: Enable MITM proxy
            user_interaction: Pause for user interaction

        Returns:
            List of Finding objects
        """
        logger.info(f"Starting dynamic analysis of {self.apk_path}")
        
        try:
            # Setup emulator
            if not self.emulator.start_emulator():
                logger.error("Failed to start emulator")
                return []

            # Decompile APK to get package name
            smali_dir = "apk_smali"
            self._decompile_apk(smali_dir)
            package_name = self.emulator.get_package_name(smali_dir)
            
            if not package_name:
                logger.error("Failed to extract package name")
                return []

            # Setup MITM proxy if enabled
            mitm = None
            if enable_mitm:
                mitm = MITMProxyManager()
                if mitm.start_proxy():
                    self.emulator.set_http_proxy()
                else:
                    logger.warning("MITM proxy setup failed")
                    mitm = None

            # Setup Frida server
            if enable_frida:
                frida = FridaHooker(package_name)
                if not frida.setup_frida_server():
                    logger.warning("Frida server setup failed")
                    enable_frida = False

            # Install and launch app
            if not self.emulator.install_apk(str(self.apk_path)):
                logger.error("Failed to install APK")
                return self.findings

            if not self.emulator.launch_app(package_name):
                logger.error("Failed to launch app")
                return self.findings

            # User interaction pause
            if user_interaction:
                logger.info("Pausing for user interaction...")
                input("Configure the app as needed, then press Enter to continue...")

            # Start Frida hooks
            if enable_frida:
                logger.info(f"Running Frida hooks for {duration}s...")
                frida_findings = frida.hook_app(duration)
                self.findings.extend(frida_findings)

            # Capture logcat
            logger.info("Capturing logcat...")
            logcat_file = "logcat.txt"
            self.emulator.capture_logcat(logcat_file, 10)
            logcat_findings = self._analyze_logcat(logcat_file)
            self.findings.extend(logcat_findings)

            # Parse MITM logs
            if mitm:
                logger.info("Analyzing network traffic...")
                mitm_findings = self._analyze_network_traffic(mitm.get_captured_traffic())
                self.findings.extend(mitm_findings)
                mitm.stop_proxy()

            logger.info(f"Dynamic analysis complete: {len(self.findings)} findings")
            return self.findings

        finally:
            # Cleanup
            self.emulator.clear_http_proxy()
            self.emulator.stop_emulator()

    def _decompile_apk(self, output_dir: str) -> bool:
        """
        Decompile APK to get manifest.

        Args:
            output_dir: Output directory

        Returns:
            True if successful
        """
        import subprocess
        
        if Path(output_dir).exists():
            return True

        try:
            subprocess.run(
                ["apktool", "d", "-f", "--no-res", str(self.apk_path), "-o", output_dir],
                capture_output=True,
                check=True,
                timeout=60
            )
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to decompile APK: {e}")
            return False

    def _analyze_logcat(self, logcat_file: str) -> List[Finding]:
        """
        Analyze logcat for sensitive data leaks.

        Args:
            logcat_file: Path to logcat file

        Returns:
            List of findings
        """
        findings = []
        logcat_path = Path(logcat_file)

        if not logcat_path.exists():
            logger.warning(f"Logcat file not found: {logcat_file}")
            return findings

        logs = logcat_path.read_text()
        matches = re.findall(self.SENSITIVE_PATTERNS, logs)

        for secret_type, secret_value in matches:
            # Filter noise
            if any(noise in secret_value for noise in self.NOISE_FILTERS):
                continue

            findings.append(Finding(
                vulnerability="Sensitive Data in Logs",
                severity=Severity.HIGH,
                message=f"Sensitive data ({secret_type}) found in logcat output",
                function="N/A",
                address="-",
                file="runtime/logcat",
                context={
                    "source": "logcat",
                    "secret_type": secret_type,
                    "secret_preview": secret_value[:50]
                },
                remediation="Remove sensitive data logging in production builds",
                references=["CWE-532: Insertion of Sensitive Information into Log File"],
                confidence=0.75
            ))

        logger.info(f"Logcat analysis found {len(findings)} issues")
        return findings

    def _analyze_network_traffic(self, mitm_log: str) -> List[Finding]:
        """
        Analyze MITM proxy logs for network issues.

        Args:
            mitm_log: MITM log contents

        Returns:
            List of findings
        """
        findings = []
        lines = mitm_log.splitlines()

        for line in lines:
            if "Sensitive data detected" in line or "Sensitive data in response" in line:
                secret_match = re.search(r"Sensitive data (?:detected|in response): (.+)", line)
                secret = secret_match.group(1) if secret_match else "-"

                findings.append(Finding(
                    vulnerability="Sensitive Data in Network Traffic",
                    severity=Severity.HIGH,
                    message=line,
                    function="N/A",
                    address="-",
                    file="network",
                    context={
                        "source": "mitmproxy",
                        "data_preview": secret[:100]
                    },
                    remediation="Encrypt sensitive data before transmission, use HTTPS",
                    references=["CWE-319: Cleartext Transmission of Sensitive Information"],
                    confidence=0.80
                ))

            elif "Request URL" in line and "http:" in line.lower():
                findings.append(Finding(
                    vulnerability="Insecure HTTP Request",
                    severity=Severity.MEDIUM,
                    message=line,
                    function="N/A",
                    address="-",
                    file="network",
                    context={"source": "mitmproxy", "protocol": "HTTP"},
                    remediation="Use HTTPS for all network requests",
                    references=["CWE-319: Cleartext Transmission"],
                    confidence=0.90
                ))

        logger.info(f"Network analysis found {len(findings)} issues")
        return findings

    def get_summary(self) -> Dict[str, Any]:
        """
        Get analysis summary.

        Returns:
            Summary dictionary
        """
        summary = {
            "total_findings": len(self.findings),
            "by_severity": {},
            "by_source": {},
            "apk": str(self.apk_path)
        }

        for finding in self.findings:
            # By severity
            sev = finding.severity.value
            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1

            # By source
            source = finding.context.get("source", "unknown")
            summary["by_source"][source] = summary["by_source"].get(source, 0) + 1

        return summary
