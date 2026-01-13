"""
APK analysis module for comprehensive Android security analysis.
"""

import os
import re
import subprocess
import shutil
from pathlib import Path
from typing import List, Dict, Tuple
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

console = Console()


class APKAnalyzer:
    """Comprehensive APK security analyzer."""

    def __init__(self, apk_path: str):
        """
        Initialize APK analyzer.

        Args:
            apk_path: Path to APK file
        """
        self.apk_path = apk_path
        self.extract_dir = Path("apk_extract")
        self.smali_dir = Path("apk_smali")
        self.dex_files = []
        self.so_files = []
        self.findings = []

    def analyze(self, include_native: bool = True, include_smali: bool = True,
                include_dex: bool = True) -> Dict:
        """
        Run comprehensive APK analysis.

        Args:
            include_native: Analyze native libraries (.so files)
            include_smali: Analyze Smali code
            include_dex: Analyze DEX bytecode

        Returns:
            Analysis results dict
        """
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console
        ) as progress:

            # Step 1: Extract APK
            task = progress.add_task("[cyan]Extracting APK...", total=100)
            self._extract_apk()
            progress.update(task, completed=100)

            # Step 2: Analyze manifest
            task = progress.add_task("[cyan]Analyzing manifest...", total=100)
            self._analyze_manifest()
            progress.update(task, completed=100)

            # Step 3: Smali analysis
            if include_smali:
                task = progress.add_task("[cyan]Analyzing Smali code...", total=100)
                self._decompile_to_smali()
                self._analyze_smali()
                progress.update(task, completed=100)

            # Step 4: Native library analysis
            if include_native and self.so_files:
                from solver_refine import analyze_and_refine_binary
                task = progress.add_task(f"[cyan]Analyzing {len(self.so_files)} native libraries...", total=len(self.so_files))

                for idx, so_file in enumerate(self.so_files):
                    try:
                        result = analyze_and_refine_binary(so_file, {})
                        if isinstance(result, dict) and "findings" in result:
                            for finding in result["findings"]:
                                finding["source"] = "native_library"
                                finding["library"] = os.path.basename(so_file)
                                self.findings.append(finding)
                    except Exception as e:
                        console.print(f"[yellow]Warning: Failed to analyze {so_file}: {e}[/yellow]")
                    progress.update(task, completed=idx+1)

            # Step 5: DEX analysis
            if include_dex and self.dex_files:
                from solver_refine import analyze_dex
                task = progress.add_task(f"[cyan]Analyzing {len(self.dex_files)} DEX files...", total=len(self.dex_files))

                for idx, dex_file in enumerate(self.dex_files):
                    try:
                        result = analyze_dex(dex_file, {})
                        if isinstance(result, dict) and "findings" in result:
                            for finding in result["findings"]:
                                finding["source"] = "dex_bytecode"
                                self.findings.append(finding)
                    except Exception as e:
                        console.print(f"[yellow]Warning: Failed to analyze {dex_file}: {e}[/yellow]")
                    progress.update(task, completed=idx+1)

        return {
            "findings": self.findings,
            "summary": {
                "analyzed_files": [self.apk_path],
                "total_findings": len(self.findings),
                "native_libraries": len(self.so_files),
                "dex_files": len(self.dex_files)
            }
        }

    def _extract_apk(self):
        """Extract APK contents."""
        # Clean up old extraction
        if self.extract_dir.exists():
            shutil.rmtree(self.extract_dir)
        self.extract_dir.mkdir(parents=True, exist_ok=True)

        # Extract with unzip
        subprocess.run(
            ["unzip", "-o", "-q", self.apk_path, "-d", str(self.extract_dir)],
            check=True,
            capture_output=True
        )

        # Find .dex and .so files
        for root, _, files in os.walk(self.extract_dir):
            for file in files:
                file_path = os.path.join(root, file)
                if file.endswith(".dex"):
                    self.dex_files.append(file_path)
                elif file.endswith(".so"):
                    self.so_files.append(file_path)

    def _decompile_to_smali(self):
        """Decompile APK to Smali code."""
        if self.smali_dir.exists():
            shutil.rmtree(self.smali_dir)

        try:
            # Try full decode
            subprocess.run(
                ["apktool", "d", "-f", self.apk_path, "-o", str(self.smali_dir)],
                check=True,
                capture_output=True,
                text=True
            )
        except subprocess.CalledProcessError:
            # Fallback: decode without resources
            try:
                subprocess.run(
                    ["apktool", "d", "-f", "--no-res", self.apk_path, "-o", str(self.smali_dir)],
                    check=True,
                    capture_output=True,
                    text=True
                )
            except subprocess.CalledProcessError as e:
                console.print(f"[red]Failed to decompile APK: {e.stderr}[/red]")
                return

    def _analyze_manifest(self):
        """Analyze AndroidManifest.xml for security issues."""
        manifest_path = self.smali_dir / "AndroidManifest.xml"
        if not manifest_path.exists():
            return

        with open(manifest_path, "r") as f:
            manifest = f.read()

            # Check for debuggable
            if 'android:debuggable="true"' in manifest:
                self.findings.append({
                    "type": "manifest_security",
                    "severity": "HIGH",
                    "file": str(manifest_path),
                    "function": "N/A",
                    "address": "-",
                    "message": "App is debuggable - allows runtime inspection",
                    "description": "The android:debuggable flag is set to true, allowing attackers to inspect app behavior at runtime",
                    "cwe": "CWE-489",
                    "source": "manifest"
                })

            # Check for exported components without permissions
            if 'android:exported="true"' in manifest and 'android:permission' not in manifest:
                self.findings.append({
                    "type": "manifest_security",
                    "severity": "MEDIUM",
                    "file": str(manifest_path),
                    "function": "N/A",
                    "address": "-",
                    "message": "Exported component without permission check",
                    "description": "Components are exported without requiring permissions, potentially allowing unauthorized access",
                    "cwe": "CWE-927",
                    "source": "manifest"
                })

            # Check for allowBackup
            if 'android:allowBackup="true"' in manifest:
                self.findings.append({
                    "type": "manifest_security",
                    "severity": "MEDIUM",
                    "file": str(manifest_path),
                    "function": "N/A",
                    "address": "-",
                    "message": "Backup allowed - data can be extracted via ADB",
                    "description": "Application data can be backed up and restored, potentially exposing sensitive information",
                    "cwe": "CWE-200",
                    "source": "manifest"
                })

    def _analyze_smali(self):
        """Analyze Smali code for vulnerabilities."""
        if not self.smali_dir.exists():
            return

        # Patterns
        base64_pattern = r"^[A-Za-z0-9+/]{40,}[=]{0,2}$"
        secret_value_pattern = r"[A-Za-z0-9+/=_\-]{16,}"
        secret_keywords = {
            r"\bpassword\b", r"\bpasswd\b", r"\bsecret\b", r"\bapikey\b",
            r"\bapi_key\b", r"\bprivatekey\b", r"\bprivate_key\b",
            r"\bauth_token\b", r"\bsession_key\b"
        }
        weak_crypto = {"MD5", "SHA1", "DES", "ECB"}

        # Walk through all Smali files
        for root, _, files in os.walk(self.smali_dir):
            for file in files:
                if not file.endswith(".smali"):
                    continue

                smali_path = os.path.join(root, file)
                self._analyze_smali_file(
                    smali_path, base64_pattern, secret_value_pattern,
                    secret_keywords, weak_crypto
                )

    def _analyze_smali_file(self, smali_path: str, base64_pattern: str,
                           secret_value_pattern: str, secret_keywords: set,
                           weak_crypto: set):
        """Analyze a single Smali file."""
        with open(smali_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            lines = content.splitlines()

            function_name = os.path.basename(smali_path).replace(".smali", "")

            # Check for Base64 encoded secrets
            if "Ljava/util/Base64" in content or "base64" in content.lower():
                self._check_base64_secrets(smali_path, lines, function_name, base64_pattern)

            # Check for insecure data storage
            if "Landroid/content/SharedPreferences" in content:
                self._check_shared_preferences(smali_path, lines, function_name)

            # Check for insecure HTTP
            if "http:" in content and "https:" not in content:
                self._check_insecure_http(smali_path, lines, function_name)

            # Check for weak cryptography
            if "Ljavax/crypto/" in content or "Ljava/security/MessageDigest" in content:
                self._check_weak_crypto(smali_path, lines, function_name, weak_crypto)

            # Check for command injection
            if "invoke-virtual" in content and "Ljava/lang/Runtime;->exec" in content:
                self.findings.append({
                    "type": "command_injection",
                    "severity": "HIGH",
                    "file": smali_path,
                    "function": function_name,
                    "address": "-",
                    "message": "Potential command injection via Runtime.exec",
                    "description": "Direct execution of system commands without validation can lead to command injection",
                    "cwe": "CWE-78",
                    "source": "smali"
                })

            # Check for hardcoded secrets
            self._check_hardcoded_secrets(smali_path, lines, function_name,
                                        secret_value_pattern, secret_keywords, base64_pattern)

    def _check_base64_secrets(self, path: str, lines: List[str], func: str, pattern: str):
        """Check for Base64-encoded secrets."""
        for i, line in enumerate(lines):
            if "const-string" in line and i+5 < len(lines):
                if any("invoke-" in lines[j] for j in range(i+1, i+6)):
                    try:
                        string_val = line.split('"')[1]
                        if re.match(pattern, string_val) and "/" not in string_val:
                            self.findings.append({
                                "type": "hardcoded_secrets",
                                "severity": "MEDIUM",
                                "file": path,
                                "function": func,
                                "address": f"Line {i+1}",
                                "message": f"Potential Base64-encoded secret detected",
                                "description": f"Found Base64-encoded string: {string_val[:50]}...",
                                "cwe": "CWE-798",
                                "source": "smali"
                            })
                    except (IndexError, ValueError):
                        continue

    def _check_shared_preferences(self, path: str, lines: List[str], func: str):
        """Check for sensitive data in SharedPreferences."""
        for i, line in enumerate(lines):
            if "const-string" in line:
                if i+3 < len(lines) and "putString" in " ".join(lines[i+1:i+3]):
                    try:
                        string_val = line.split('"')[1]
                        self.findings.append({
                            "type": "insecure_storage",
                            "severity": "HIGH",
                            "file": path,
                            "function": func,
                            "address": f"Line {i+1}",
                            "message": f"Sensitive data stored in SharedPreferences",
                            "description": f"Data '{string_val}' stored without encryption",
                            "cwe": "CWE-922",
                            "source": "smali"
                        })
                    except (IndexError, ValueError):
                        continue

    def _check_insecure_http(self, path: str, lines: List[str], func: str):
        """Check for insecure HTTP usage."""
        for i, line in enumerate(lines):
            if "const-string" in line and "http:" in line:
                if i+5 < len(lines) and any("invoke-virtual" in lines[j] for j in range(i+1, i+6)):
                    # Skip false positives
                    if "org/apache/xml/" in path:
                        continue

                    self.findings.append({
                        "type": "insecure_communication",
                        "severity": "HIGH",
                        "file": path,
                        "function": func,
                        "address": f"Line {i+1}",
                        "message": "Insecure HTTP usage in network call",
                        "description": "App uses unencrypted HTTP instead of HTTPS",
                        "cwe": "CWE-319",
                        "source": "smali"
                    })
                    break

    def _check_weak_crypto(self, path: str, lines: List[str], func: str, weak_crypto: set):
        """Check for weak cryptography."""
        for i, line in enumerate(lines):
            if "const-string" in line and i+10 < len(lines):
                try:
                    string_val = line.split('"')[1]
                    if any(wc in string_val for wc in weak_crypto):
                        context = " ".join(lines[i:i+10])
                        if "Ljavax/crypto/Cipher" in context or "SecretKey" in context:
                            self.findings.append({
                                "type": "weak_cryptography",
                                "severity": "MEDIUM",
                                "file": path,
                                "function": func,
                                "address": f"Line {i+1}",
                                "message": f"Weak cryptographic algorithm: {string_val}",
                                "description": f"Use of weak crypto algorithm {string_val} detected",
                                "cwe": "CWE-327",
                                "source": "smali"
                            })
                except (IndexError, ValueError):
                    continue

    def _check_hardcoded_secrets(self, path: str, lines: List[str], func: str,
                                 secret_pattern: str, keywords: set, base64_pattern: str):
        """Check for hardcoded secrets."""
        for i, line in enumerate(lines):
            if "const-string" not in line:
                continue

            try:
                string_val = line.split('"')[1]
                if len(string_val) < 16:
                    continue

                string_lower = string_val.lower()
                has_secret = any(re.search(kw, string_lower) for kw in keywords)
                looks_like_value = re.match(secret_pattern, string_val)

                if has_secret and looks_like_value:
                    # Filter false positives
                    if self._is_likely_false_positive(string_val):
                        continue

                    is_base64 = re.match(base64_pattern, string_val)
                    severity = "HIGH" if is_base64 else "MEDIUM"

                    self.findings.append({
                        "type": "hardcoded_secrets",
                        "severity": severity,
                        "file": path,
                        "function": func,
                        "address": f"Line {i+1}",
                        "message": f"Hardcoded sensitive string detected",
                        "description": f"Potential secret: {string_val[:30]}...",
                        "cwe": "CWE-798",
                        "source": "smali"
                    })
            except (IndexError, ValueError):
                continue

    def _is_likely_false_positive(self, string_val: str) -> bool:
        """Check if string is likely a false positive."""
        # Filter method names, class names, etc.
        if re.match(r"^(get|set|m[A-Z]|on[A-Z]|[A-Z][a-z]+(?:Fragment|Activity|Service|Receiver))", string_val):
            return True
        if string_val.endswith(("Impl", "Adapter", "View", "Listener", "Handler", "Manager")):
            return True
        if re.match(r"^[A-Z_]+$", string_val):
            return True
        if re.match(r"^(?:com|org|android|x)\.", string_val):
            return True
        if re.match(r"https?://", string_val):
            return True
        return False

    def cleanup(self):
        """Clean up extracted files."""
        if self.extract_dir.exists():
            shutil.rmtree(self.extract_dir)
        if self.smali_dir.exists():
            shutil.rmtree(self.smali_dir)
