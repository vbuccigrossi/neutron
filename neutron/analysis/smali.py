"""
Smali Code Analysis Module

Analyzes decompiled Smali code from Android APKs for security vulnerabilities.

This module provides:
- Manifest analysis (debuggable, exported components)
- Hardcoded secrets detection
- Weak cryptography usage
- Insecure data storage (SharedPreferences)
- Insecure network communication (HTTP)
- Command injection risks
- Logging of sensitive data
- And more Android-specific vulnerabilities

Version: 2.0.0
Author: Neutron Team
"""

import os
import re
import subprocess
from typing import List, Dict, Any, Optional
from pathlib import Path

from neutron.core.logger import get_logger
from neutron.detection.base import Finding, Severity

logger = get_logger(__name__)


class SmaliAnalyzer:
    """
    Analyzes Smali code for Android-specific security vulnerabilities.

    This analyzer decompiles APKs using apktool and scans the resulting
    Smali code for common security issues.
    """

    # Patterns for detection
    BASE64_PATTERN = r"^[A-Za-z0-9+/]{40,}[=]{0,2}$"
    SECRET_VALUE_PATTERN = r"[A-Za-z0-9+/=_\-]{16,}"

    # Keywords indicating secrets
    SECRET_KEYWORDS = {
        r"\bpassword\b", r"\bpasswd\b", r"\bsecret\b",
        r"\bapikey\b", r"\bapi_key\b", r"\bprivatekey\b",
        r"\bprivate_key\b", r"\bauth_token\b", r"\bsession_key\b"
    }

    # Weak cryptographic algorithms
    WEAK_CRYPTO = {"MD5", "SHA1", "DES", "ECB"}

    def __init__(self, apk_path: str, output_dir: Optional[str] = None):
        """
        Initialize Smali analyzer.

        Args:
            apk_path: Path to the APK file
            output_dir: Directory for decompiled output (default: apk_smali)
        """
        self.apk_path = Path(apk_path)
        self.output_dir = Path(output_dir) if output_dir else Path("apk_smali")
        self.findings: List[Finding] = []

        if not self.apk_path.exists():
            raise FileNotFoundError(f"APK not found: {apk_path}")

    def analyze(self) -> List[Finding]:
        """
        Perform complete Smali analysis.

        Returns:
            List of Finding objects
        """
        logger.info(f"Starting Smali analysis of {self.apk_path}")

        # Decompile APK
        if not self._decompile_apk():
            logger.error("Failed to decompile APK")
            return []

        # Analyze manifest
        self._analyze_manifest()

        # Analyze Smali files
        self._analyze_smali_files()

        logger.info(f"Smali analysis complete: {len(self.findings)} findings")
        return self.findings

    def _decompile_apk(self) -> bool:
        """
        Decompile APK using apktool.

        Returns:
            True if successful, False otherwise
        """
        if self.output_dir.exists():
            logger.debug(f"Smali directory already exists: {self.output_dir}")
            return True

        logger.info(f"Decompiling APK to {self.output_dir}")

        try:
            # Try full decode first
            result = subprocess.run(
                ["apktool", "d", "-f", str(self.apk_path), "-o", str(self.output_dir)],
                capture_output=True,
                text=True,
                check=True
            )
            logger.debug(f"Apktool output: {result.stdout}")
            return True

        except subprocess.CalledProcessError as e:
            logger.warning(f"Full decode failed: {e.stderr}")
            logger.info("Attempting decode without resources...")

            try:
                # Try without resources
                result = subprocess.run(
                    ["apktool", "d", "-f", "--no-res", str(self.apk_path), "-o", str(self.output_dir)],
                    capture_output=True,
                    text=True,
                    check=True
                )
                logger.debug(f"Apktool output (no-res): {result.stdout}")
                return True

            except subprocess.CalledProcessError as e:
                logger.error(f"Failed to decompile APK: {e.stderr}")
                return False

    def _analyze_manifest(self):
        """Analyze AndroidManifest.xml for security issues."""
        manifest_path = self.output_dir / "AndroidManifest.xml"

        if not manifest_path.exists():
            logger.warning("AndroidManifest.xml not found")
            return

        logger.debug("Analyzing AndroidManifest.xml")
        manifest = manifest_path.read_text()

        # Check if app is debuggable
        if 'android:debuggable="true"' in manifest:
            self.findings.append(Finding(
                vulnerability="Debuggable Application",
                severity=Severity.HIGH,
                message="App is debuggable in production - allows attackers to inspect and modify app behavior",
                function="N/A",
                address="-",
                file=str(manifest_path),
                context={"manifest_attribute": "android:debuggable=true"},
                remediation="Remove android:debuggable=\"true\" from AndroidManifest.xml for production builds",
                references=["CWE-489: Active Debug Code"],
                confidence=1.0
            ))

        # Check for exported components without permissions
        if 'android:exported="true"' in manifest and 'android:permission' not in manifest:
            self.findings.append(Finding(
                vulnerability="Exported Component Without Permission",
                severity=Severity.MEDIUM,
                message="Component is exported without required permissions - may be accessed by malicious apps",
                function="N/A",
                address="-",
                file=str(manifest_path),
                context={"manifest_attribute": "android:exported=true"},
                remediation="Add android:permission attribute to exported components or set exported=false",
                references=["CWE-927: Use of Implicit Intent for Sensitive Communication"],
                confidence=0.85
            ))

    def _analyze_smali_files(self):
        """Analyze all Smali files for vulnerabilities."""
        smali_files = list(self.output_dir.rglob("*.smali"))
        logger.info(f"Analyzing {len(smali_files)} Smali files")

        for smali_file in smali_files:
            try:
                self._analyze_single_file(smali_file)
            except Exception as e:
                logger.warning(f"Error analyzing {smali_file}: {e}")

    def _analyze_single_file(self, smali_path: Path):
        """Analyze a single Smali file."""
        content = smali_path.read_text(encoding="utf-8")
        lines = content.splitlines()

        # Run all detection methods
        self._detect_base64_secrets(smali_path, content, lines)
        self._detect_shared_preferences(smali_path, content, lines)
        self._detect_http_usage(smali_path, content, lines)
        self._detect_weak_crypto(smali_path, content, lines)
        self._detect_debugger_checks(smali_path, content)
        self._detect_runtime_exec(smali_path, content)
        self._detect_deserialization(smali_path, content, lines)
        self._detect_native_libraries(smali_path, content)
        self._detect_string_comparison(smali_path, content)
        self._detect_logging(smali_path, content, lines)
        self._detect_hardcoded_secrets(smali_path, content, lines)

    def _detect_base64_secrets(self, smali_path: Path, content: str, lines: List[str]):
        """Detect Base64-encoded secrets."""
        if "Ljava/util/Base64" not in content and "base64" not in content.lower():
            return

        for i, line in enumerate(lines):
            if "const-string" in line and i + 5 < len(lines):
                # Check if followed by invoke
                if any("invoke-" in lines[j] for j in range(i + 1, i + 6)):
                    try:
                        string_val = line.split('"')[1]
                        if re.match(self.BASE64_PATTERN, string_val) and "/" not in string_val:
                            self.findings.append(Finding(
                                vulnerability="Hardcoded Base64 Secret",
                                severity=Severity.MEDIUM,
                                message=f"Potential Base64-encoded secret: {string_val[:50]}...",
                                function=smali_path.stem,
                                address=f"Line {i + 1}",
                                file=str(smali_path),
                                context={"secret_preview": string_val[:100], "encoding": "base64"},
                                remediation="Store secrets securely using Android Keystore or encrypted SharedPreferences",
                                references=["CWE-798: Use of Hard-coded Credentials"],
                                confidence=0.70
                            ))
                    except IndexError:
                        pass

    def _detect_shared_preferences(self, smali_path: Path, content: str, lines: List[str]):
        """Detect insecure SharedPreferences usage."""
        if "Landroid/content/SharedPreferences" not in content:
            return

        for i, line in enumerate(lines):
            if "const-string" in line:
                # Check for putString in next few lines
                context = " ".join(lines[i + 1:i + 3])
                if "invoke-interface" in context and "putString" in context:
                    try:
                        string_val = line.split('"')[1]
                        self.findings.append(Finding(
                            vulnerability="Insecure Data Storage",
                            severity=Severity.HIGH,
                            message=f"Sensitive data stored in SharedPreferences: {string_val}",
                            function=smali_path.stem,
                            address=f"Line {i + 1}",
                            file=str(smali_path),
                            context={"storage_key": string_val, "storage_type": "SharedPreferences"},
                            remediation="Use EncryptedSharedPreferences from AndroidX Security library",
                            references=["CWE-312: Cleartext Storage of Sensitive Information"],
                            confidence=0.80
                        ))
                    except IndexError:
                        pass

    def _detect_http_usage(self, smali_path: Path, content: str, lines: List[str]):
        """Detect insecure HTTP usage."""
        if "http:" not in content or "https:" in content:
            return

        for i, line in enumerate(lines):
            if "const-string" in line and "http:" in line:
                # Check if followed by network call
                if i + 5 < len(lines) and any("invoke-virtual" in lines[j] for j in range(i + 1, i + 6)):
                    # Filter out Apache XML unless WhatsApp-specific
                    if "org/apache/xml/" in str(smali_path):
                        context_lines = lines[max(0, i - 10):i + 10]
                        if not any("com/whatsapp/" in l for l in context_lines):
                            continue

                    self.findings.append(Finding(
                        vulnerability="Insecure Communication",
                        severity=Severity.HIGH,
                        message="Insecure HTTP usage in network call - traffic can be intercepted",
                        function=smali_path.stem,
                        address=f"Line {i + 1}",
                        file=str(smali_path),
                        context={"protocol": "HTTP"},
                        remediation="Use HTTPS instead of HTTP for all network communications",
                        references=["CWE-319: Cleartext Transmission of Sensitive Information"],
                        confidence=0.85
                    ))

    def _detect_weak_crypto(self, smali_path: Path, content: str, lines: List[str]):
        """Detect weak cryptography usage."""
        if "Ljavax/crypto/" not in content and "Ljava/security/MessageDigest" not in content:
            return

        for i, line in enumerate(lines):
            if "const-string" in line and i + 10 < len(lines):
                try:
                    string_val = line.split('"')[1]
                    if any(wc in string_val for wc in self.WEAK_CRYPTO):
                        context = " ".join(lines[i:i + 10])
                        if "Ljavax/crypto/Cipher" in context or "SecretKey" in context:
                            self.findings.append(Finding(
                                vulnerability="Weak Cryptography",
                                severity=Severity.MEDIUM,
                                message=f"Weak cryptographic algorithm used: {string_val}",
                                function=smali_path.stem,
                                address=f"Line {i + 1}",
                                file=str(smali_path),
                                context={"algorithm": string_val},
                                remediation="Use strong algorithms: AES-256-GCM, RSA-2048+, SHA-256+",
                                references=["CWE-327: Use of a Broken or Risky Cryptographic Algorithm"],
                                confidence=0.75
                            ))
                except IndexError:
                    pass

    def _detect_debugger_checks(self, smali_path: Path, content: str):
        """Detect debugger detection code."""
        if "isDebuggerConnected" in content:
            self.findings.append(Finding(
                vulnerability="Anti-Tampering",
                severity=Severity.LOW,
                message="Debugger detection code present",
                function=smali_path.stem,
                address="-",
                file=str(smali_path),
                context={"detection_type": "debugger"},
                remediation="INFO: App implements anti-debugging - expected for security-sensitive apps",
                references=["CWE-656: Reliance on Security Through Obscurity"],
                confidence=1.0
            ))

    def _detect_runtime_exec(self, smali_path: Path, content: str):
        """Detect Runtime.exec usage (potential command injection)."""
        if "invoke-virtual" in content and "Ljava/lang/Runtime;->exec" in content:
            self.findings.append(Finding(
                vulnerability="Command Injection Risk",
                severity=Severity.HIGH,
                message="Potential command injection via Runtime.exec",
                function=smali_path.stem,
                address="-",
                file=str(smali_path),
                context={"method": "Runtime.exec"},
                remediation="Validate all input to Runtime.exec, use ProcessBuilder with validated arguments",
                references=["CWE-78: OS Command Injection"],
                confidence=0.75
            ))

    def _detect_deserialization(self, smali_path: Path, content: str, lines: List[str]):
        """Detect insecure deserialization."""
        # Skip stubs and proxies
        if "Stub" in str(smali_path) or "Proxy" in str(smali_path):
            return

        if "Landroid/os/Parcel;->read" not in content:
            return

        for i, line in enumerate(lines):
            if "Landroid/os/Parcel;->read" in line:
                # Check for ObjectInputStream usage
                if i + 5 < len(lines) and any("invoke-virtual" in lines[j] for j in range(i + 1, i + 6)):
                    if "Ljava/io/ObjectInputStream" in content:
                        self.findings.append(Finding(
                            vulnerability="Insecure Deserialization",
                            severity=Severity.MEDIUM,
                            message="Potential deserialization vulnerability with dynamic input",
                            function=smali_path.stem,
                            address=f"Line {i + 1}",
                            file=str(smali_path),
                            context={"deserializer": "Parcel/ObjectInputStream"},
                            remediation="Validate deserialized object types, use type-safe serialization",
                            references=["CWE-502: Deserialization of Untrusted Data"],
                            confidence=0.70
                        ))

    def _detect_native_libraries(self, smali_path: Path, content: str):
        """Detect native library loading."""
        if "Ljava/lang/System;->loadLibrary" in content:
            self.findings.append(Finding(
                vulnerability="Native Code Dependency",
                severity=Severity.MEDIUM,
                message="Loads native library - analyze .so files for vulnerabilities",
                function=smali_path.stem,
                address="-",
                file=str(smali_path),
                context={"method": "System.loadLibrary"},
                remediation="INFO: Analyze native .so libraries with binary analysis tools",
                references=["CWE-494: Download of Code Without Integrity Check"],
                confidence=0.60
            ))

    def _detect_string_comparison(self, smali_path: Path, content: str):
        """Detect native string comparison (anti-tampering)."""
        if "invoke-static" in content and "strcmp" in content:
            self.findings.append(Finding(
                vulnerability="Anti-Tampering",
                severity=Severity.LOW,
                message="Native string comparison - potential tampering check",
                function=smali_path.stem,
                address="-",
                file=str(smali_path),
                context={"detection_type": "string_comparison"},
                remediation="INFO: App implements integrity checks - expected for security-sensitive apps",
                references=["CWE-656: Reliance on Security Through Obscurity"],
                confidence=0.65
            ))

    def _detect_logging(self, smali_path: Path, content: str, lines: List[str]):
        """Detect sensitive data in logs."""
        if "Landroid/util/Log;" not in content:
            return

        for i, line in enumerate(lines):
            if "const-string" in line:
                context = " ".join(lines[i + 1:i + 3])
                if "invoke-static" in context and "Log" in context:
                    try:
                        string_val = line.split('"')[1]
                        # Check if potentially sensitive
                        if any(kw in string_val.lower() for kw in ["password", "token", "key", "secret"]):
                            self.findings.append(Finding(
                                vulnerability="Sensitive Data in Logs",
                                severity=Severity.MEDIUM,
                                message=f"Potential sensitive data logged: {string_val[:50]}...",
                                function=smali_path.stem,
                                address=f"Line {i + 1}",
                                file=str(smali_path),
                                context={"log_message": string_val[:100]},
                                remediation="Remove sensitive data from log statements in production builds",
                                references=["CWE-532: Insertion of Sensitive Information into Log File"],
                                confidence=0.70
                            ))
                    except IndexError:
                        pass

    def _detect_hardcoded_secrets(self, smali_path: Path, content: str, lines: List[str]):
        """Detect hardcoded secrets in string constants."""
        for i, line in enumerate(lines):
            if "const-string" not in line:
                continue

            try:
                string_val = line.split('"')[1]
                if not string_val or len(string_val) < 16:
                    continue

                string_lower = string_val.lower()
                has_secret = any(re.search(kw, string_lower) for kw in self.SECRET_KEYWORDS)
                looks_like_value = re.match(self.SECRET_VALUE_PATTERN, string_val)

                if has_secret and looks_like_value:
                    # Filter out false positives
                    if self._is_likely_false_positive(string_val):
                        continue

                    is_base64 = re.match(self.BASE64_PATTERN, string_val)
                    severity = Severity.HIGH if is_base64 else Severity.MEDIUM

                    self.findings.append(Finding(
                        vulnerability="Hardcoded Secret",
                        severity=severity,
                        message=f"Hardcoded sensitive string detected: {string_val[:50]}...",
                        function=smali_path.stem,
                        address=f"Line {i + 1}",
                        file=str(smali_path),
                        context={
                            "secret_preview": string_val[:100],
                            "is_base64": is_base64
                        },
                        remediation="Store secrets in Android Keystore, use environment variables, or encrypt with device-specific keys",
                        references=["CWE-798: Use of Hard-coded Credentials"],
                        confidence=0.75 if is_base64 else 0.65
                    ))
            except IndexError:
                continue

    def _is_likely_false_positive(self, string_val: str) -> bool:
        """Check if string is likely a false positive."""
        # Android method/class names
        if re.match(r"^(get|set|m[A-Z]|on[A-Z]|[A-Z][a-z]+(Fragment|Activity|Service|Receiver|Adapter|View|Listener|Handler|Manager))", string_val):
            return True

        # Common suffixes
        if string_val.endswith(("Impl", "Adapter", "View", "Listener", "Handler", "Manager", "Type", "Options", "Event", "EditText", "State", "Result")):
            return True

        # Constants
        if re.match(r"^[A-Z_]+$", string_val):
            return True

        # Package names
        if re.match(r"^(com|org|android|x)\.", string_val):
            return True

        # URLs
        if re.match(r"https?://", string_val):
            return True

        # Log/error messages
        if re.search(r"(log|error|invalid\s+)", string_val.lower()):
            return True

        return False

    def get_summary(self) -> Dict[str, Any]:
        """
        Get analysis summary.

        Returns:
            Dictionary with summary statistics
        """
        summary = {
            "total_findings": len(self.findings),
            "by_severity": {},
            "by_vulnerability": {},
            "analyzed_apk": str(self.apk_path),
            "smali_directory": str(self.output_dir)
        }

        # Count by severity
        for finding in self.findings:
            sev = finding.severity.value
            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1

            vuln = finding.vulnerability
            summary["by_vulnerability"][vuln] = summary["by_vulnerability"].get(vuln, 0) + 1

        return summary
