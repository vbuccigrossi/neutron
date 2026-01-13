"""
Frida Hooking for Runtime Analysis

Provides Frida-based runtime instrumentation for detecting security issues.
"""

import subprocess
import time
import re
from typing import List, Optional
from pathlib import Path

from neutron.core.logger import get_logger
from neutron.detection.base import Finding, Severity

logger = get_logger(__name__)


class FridaHooker:
    """
    Manages Frida instrumentation for runtime analysis.

    Hooks into app runtime to detect:
    - Weak cryptography
    - Secret key usage
    - Unencrypted HTTP
    - Sensitive data in storage
    - SQL injection risks
    """

    def __init__(self, package_name: str, hooks_script: Optional[str] = None):
        """
        Initialize Frida hooker.

        Args:
            package_name: Target Android package name
            hooks_script: Path to Frida hooks script (default: frida_hooks.js)
        """
        self.package_name = package_name
        self.hooks_script = Path(hooks_script) if hooks_script else Path("frida_hooks.js")
        self.frida_process: Optional[subprocess.Popen] = None

    def setup_frida_server(self) -> bool:
        """
        Setup Frida server on the device.

        Returns:
            True if successful, False otherwise
        """
        logger.info("Setting up Frida server...")

        try:
            # Check if frida-server is already running
            result = subprocess.run(
                ["adb", "shell", "ps | grep frida-server"],
                capture_output=True,
                text=True,
                timeout=5
            )

            if "frida-server" in result.stdout:
                logger.info("Frida server already running")
                return True

            # Start frida-server
            subprocess.Popen(
                ["adb", "shell", "/data/local/tmp/frida-server &"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            time.sleep(3)  # Give it time to start

            logger.info("Frida server started")
            return True

        except Exception as e:
            logger.error(f"Failed to setup Frida server: {e}")
            return False

    def hook_app(self, duration: int = 20) -> List[Finding]:
        """
        Hook into app and collect runtime data.

        Args:
            duration: Duration to run hooks in seconds

        Returns:
            List of findings from runtime analysis
        """
        if not self.hooks_script.exists():
            logger.error(f"Frida hooks script not found: {self.hooks_script}")
            return []

        logger.info(f"Starting Frida hooks on {self.package_name}...")

        try:
            # Run Frida
            self.frida_process = subprocess.Popen(
                ["frida", "-U", "-f", self.package_name, "-l", str(self.hooks_script), "--no-pause"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            # Wait for duration
            time.sleep(duration)

            # Get output
            frida_output, frida_error = self.frida_process.communicate(timeout=10)
            self.frida_process = None

            # Parse findings
            findings = self._parse_frida_output(frida_output)

            logger.info(f"Frida analysis found {len(findings)} issues")
            return findings

        except subprocess.TimeoutExpired:
            logger.warning("Frida process timed out")
            if self.frida_process:
                self.frida_process.kill()
                self.frida_process = None
            return []

        except Exception as e:
            logger.error(f"Frida hooking failed: {e}")
            if self.frida_process:
                self.frida_process.kill()
                self.frida_process = None
            return []

    def _parse_frida_output(self, output: str) -> List[Finding]:
        """
        Parse Frida output to extract findings.

        Args:
            output: Frida stdout

        Returns:
            List of Finding objects
        """
        findings = []
        lines = output.splitlines()

        for line in lines:
            # Weak cryptography
            if "Weak cryptography" in line:
                findings.append(Finding(
                    vulnerability="Weak Cryptography",
                    severity=Severity.HIGH,
                    message=line,
                    function="Cipher.getInstance",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "line": line},
                    remediation="Use strong algorithms: AES-256-GCM, RSA-2048+",
                    references=["CWE-327: Use of a Broken or Risky Cryptographic Algorithm"],
                    confidence=0.90
                ))

            # Secret key detection
            elif "SecretKeySpec init" in line:
                secret_match = re.search(r"key: ([^\s]+)", line)
                secret = secret_match.group(1) if secret_match else "-"
                findings.append(Finding(
                    vulnerability="Sensitive Data Exposure",
                    severity=Severity.MEDIUM,
                    message=line,
                    function="SecretKeySpec",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "secret_preview": secret[:20]},
                    remediation="Store encryption keys in Android Keystore",
                    references=["CWE-320: Key Management Errors"],
                    confidence=0.75
                ))

            # Unencrypted HTTP
            elif "Unencrypted HTTP" in line:
                findings.append(Finding(
                    vulnerability="Insecure Communication",
                    severity=Severity.HIGH,
                    message=line,
                    function="HttpURLConnection.connect",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "protocol": "HTTP"},
                    remediation="Use HTTPS for all network communications",
                    references=["CWE-319: Cleartext Transmission of Sensitive Information"],
                    confidence=0.90
                ))

            # File storage
            elif "Sensitive data in file" in line:
                secret_match = re.search(r"WARNING: Sensitive data in file: (.+)", line)
                secret = secret_match.group(1) if secret_match else "-"
                findings.append(Finding(
                    vulnerability="Sensitive Data Leak",
                    severity=Severity.HIGH,
                    message=line,
                    function="FileOutputStream.write",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "data_preview": secret[:50]},
                    remediation="Encrypt sensitive data before writing to files",
                    references=["CWE-312: Cleartext Storage of Sensitive Information"],
                    confidence=0.80
                ))

            # SharedPreferences
            elif "Sensitive data in SharedPreferences" in line:
                secret_match = re.search(r"WARNING: Sensitive data in SharedPreferences: (.+)", line)
                secret = secret_match.group(1) if secret_match else "-"
                findings.append(Finding(
                    vulnerability="Sensitive Data Leak",
                    severity=Severity.HIGH,
                    message=line,
                    function="SharedPreferences.putString",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "data_preview": secret[:50]},
                    remediation="Use EncryptedSharedPreferences",
                    references=["CWE-312: Cleartext Storage of Sensitive Information"],
                    confidence=0.85
                ))

            # SQL injection
            elif "Sensitive data in SQL" in line:
                secret_match = re.search(r"WARNING: Sensitive data in SQL: (.+)", line)
                secret = secret_match.group(1) if secret_match else "-"
                findings.append(Finding(
                    vulnerability="Sensitive Data Leak",
                    severity=Severity.HIGH,
                    message=line,
                    function="SQLiteDatabase.execSQL",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "query_preview": secret[:100]},
                    remediation="Use parameterized queries, encrypt database",
                    references=["CWE-89: SQL Injection", "CWE-312: Cleartext Storage"],
                    confidence=0.80
                ))

            # WebView
            elif "Unencrypted WebView URL" in line:
                findings.append(Finding(
                    vulnerability="Insecure Communication",
                    severity=Severity.HIGH,
                    message=line,
                    function="WebView.loadUrl",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "component": "WebView"},
                    remediation="Load only HTTPS URLs in WebView",
                    references=["CWE-319: Cleartext Transmission"],
                    confidence=0.85
                ))

            # Clipboard
            elif "Sensitive data in clipboard" in line:
                secret_match = re.search(r"WARNING: Sensitive data in clipboard: (.+)", line)
                secret = secret_match.group(1) if secret_match else "-"
                findings.append(Finding(
                    vulnerability="Sensitive Data Leak",
                    severity=Severity.HIGH,
                    message=line,
                    function="ClipboardManager.setPrimaryClip",
                    address="-",
                    file="runtime",
                    context={"source": "frida", "data_preview": secret[:50]},
                    remediation="Avoid copying sensitive data to clipboard",
                    references=["CWE-200: Exposure of Sensitive Information"],
                    confidence=0.75
                ))

        return findings

    def stop_hooks(self):
        """Stop Frida hooks."""
        if self.frida_process:
            logger.info("Stopping Frida hooks...")
            try:
                self.frida_process.terminate()
                self.frida_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.frida_process.kill()
            finally:
                self.frida_process = None

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.stop_hooks()
