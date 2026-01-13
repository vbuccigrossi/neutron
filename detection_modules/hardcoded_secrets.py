# detection_modules/hardcoded_secrets.py
from .base_module import DetectionModule
from z3 import Solver, String, Bool, sat
import re
import math
import logging
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer,
    BenignPatternDetector
)

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class HardcodedSecretsDetector(DetectionModule):
    SECRET_PATTERNS = [
        r"(?i)(pass|pwd|password|key|secret|token|api[_-]?key|priv[_-]?key)\s*[:=]\s*['\"]?\w*[A-Za-z0-9\-@!$%^*+=]{12,}\w*['\"]?",  # Key=value, min 12 chars
        r"[A-Za-z0-9+/]{24,}[=]{0,2}",  # Base64-like, longer threshold
        r"0x[0-9a-fA-F]{12,}",  # Hex constants, longer threshold
        r"['\"][A-Za-z0-9\-_@!$%^*+=]{20,}['\"]",  # High-entropy strings, min 20 chars
        # API key patterns
        r"sk_live_[A-Za-z0-9]{24,}",  # Stripe secret key
        r"AIza[A-Za-z0-9_-]{35}",  # Google API key
        r"AKIA[A-Z0-9]{16}",  # AWS access key
        r"[gG][hH][pP]_[A-Za-z0-9_]{36}"  # GitHub personal access token
    ]
    SENSITIVE_FUNCTIONS = {
        "strcmp", "strncmp", "memcmp",  # Comparison
        "EVP_EncryptInit", "EVP_DecryptInit", "RAND_seed", "AES_set_encrypt_key",  # Crypto
        "printf", "fprintf", "sprintf", "syslog", "write", "send", "SSL_write"  # Output
    }
    DYNAMIC_SOURCES = {
        "RAND_bytes", "getenv", "read", "recv", "SSL_read", "scanf", "fscanf", "sscanf"
    }
    BENIGN_STRINGS = {
        "extra", "%s", "%d", "test", "buf", "input", "data", "output",
        "true", "false", "null", "error", "info", "debug"
    }

    def __init__(self):
        """Initialize hardcoded secrets detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.70)
        self.benign_detector = BenignPatternDetector()
        self.entropy_threshold = 3.0  # Increased for better accuracy

    def _calculate_entropy(self, s: str) -> float:
        """Basic Shannon entropy to filter low-complexity strings."""
        if len(s) < 8:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        entropy = 0
        for count in freq.values():
            p = count / len(s)
            entropy -= p * math.log2(p)
        return entropy

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        strings = func.get("strings", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Identify potential secrets
        potential_secrets = {}
        for s in strings:
            secret = s.get("string", "")
            addr = s.get("address", "")

            # Enhanced filtering with benign pattern detector
            is_benign, reason = self.benign_detector.is_benign(secret)
            if is_benign or secret in self.BENIGN_STRINGS or "%" in secret:
                continue

            if any(re.search(pattern, secret) for pattern in self.SECRET_PATTERNS):
                if self._calculate_entropy(secret) > self.entropy_threshold:
                    potential_secrets[addr] = secret

        # Step 2: Check constants in disassembly
        for instr in disasm:
            instr_text = instr.get("instruction", "")
            addr = instr.get("address", "")
            if "MOV" in instr_text.upper():
                match = (re.search(r"0x[0-9a-fA-F]{12,}", instr_text) or 
                         re.search(r"['\"][A-Za-z0-9\-_@!$%^*+=]{20,}['\"]", instr_text))
                if match:
                    secret = match.group(0)
                    if self._calculate_entropy(secret) > 2.5 and secret not in self.BENIGN_STRINGS:
                        potential_secrets[addr] = secret

        # Step 3: Filter out dynamic or overwritten secrets
        dynamic_vars = set()
        for call in calls:
            if call.get("target", "") in self.DYNAMIC_SOURCES:
                dest = self._get_assigned_var(disasm, call.get("address", ""))
                if dest:
                    dynamic_vars.add(dest)

        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest = dest.strip()
                src = src.strip()
                if dest in potential_secrets and (src in tainted_params or src in dynamic_vars):
                    potential_secrets.pop(dest, None)

        # Step 4: Analyze usage
        for addr, secret in potential_secrets.items():
            is_dynamic = False
            is_sensitive = False
            is_exposed = False
            
            # Double-check dynamic origin
            for call in calls:
                call_addr = call.get("address", "")
                if call_addr < addr and call.get("target", "") in self.DYNAMIC_SOURCES:
                    dest = self._get_assigned_var(disasm, call_addr)
                    if dest and dest in secret:
                        is_dynamic = True
                        break
            
            # Check usage in sensitive functions
            for call in calls:
                call_addr = call.get("address", "")
                target = call.get("target", "")
                if target in self.SENSITIVE_FUNCTIONS and call_addr > addr:
                    args = self._get_call_args(disasm, call_addr)
                    if any(secret in arg for arg in args):
                        is_sensitive = True
                        if target in {"printf", "fprintf", "sprintf", "syslog", "write", "send", "SSL_write"}:
                            is_exposed = True
            
            # Model and flag
            secret_val = String(f"{func_name}_{addr}_secret")
            solver.add(secret_val == secret)
            hardcoded = Bool(f"{func_name}_{addr}_hardcoded")
            solver.add(hardcoded == (not is_dynamic))
            
            if not is_dynamic:
                self._add_potential_finding(func_name, addr, secret, is_sensitive, is_exposed)

    def _add_potential_finding(self, func_name, addr, secret, is_sensitive, is_exposed):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, secret, is_sensitive, is_exposed))

    def _get_assigned_var(self, disasm: list, call_addr: str) -> str:
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(i, min(i + 5, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "MOV" in next_instr and ("=" in next_instr or "," in next_instr):
                        return next_instr.split("=")[0].strip() if "=" in next_instr else next_instr.split(",")[0].strip()
        return None

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = instr.get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):
                        try:
                            args.append(prev.split(", ")[1].strip())
                        except IndexError:
                            pass
                    elif "CALL" in prev:
                        break
        return args[::-1]

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, secret, is_sensitive, is_exposed in self._potential_findings:
                    if f_name != func_name:
                        continue

                    hardcoded = Bool(f"{func_name}_{addr}_hardcoded")
                    if model.eval(hardcoded, model_completion=True):
                        # Calculate dynamic confidence
                        indicators = []
                        if is_sensitive:
                            indicators.append(ConfidenceIndicator.USED_IN_CRYPTO)
                        if is_exposed:
                            indicators.append(ConfidenceIndicator.OUTPUT_TO_LOGS)
                        if len(secret) > 30:  # Very long secret = likely real
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                        # Check for known API key patterns
                        if any(re.search(p, secret) for p in [
                            r"sk_live_", r"AIza", r"AKIA", r"ghp_"
                        ]):
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)

                        confidence = self.confidence_calc.calculate(indicators)

                        message = f"Hardcoded secret detected: '{secret[:50]}...' (confidence: {confidence:.2f})"
                        severity = "MEDIUM"
                        if is_sensitive:
                            message += " (used in sensitive operation)"
                            severity = "HIGH"
                        if is_exposed:
                            message += " (exposed via output)"
                            severity = "CRITICAL"

                        finding_key = (func_name, addr, secret)
                        if finding_key not in reported:
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Hardcoded Secret",
                                "message": message,
                                "severity": severity,
                                "confidence": confidence,
                                "address": addr,
                                "file": options.get("binary_path", "N/A"),
                                "context": context,
                                "cwe": "CWE-798",
                                "remediation": self._get_remediation(is_sensitive, is_exposed)
                            })
                            reported.add(finding_key)
                del self._potential_findings

        return findings

    def _get_remediation(self, is_sensitive: bool, is_exposed: bool) -> str:
        """Generate remediation guidance."""
        if is_exposed:
            return "CRITICAL: Remove hardcoded secret immediately. Use environment variables, key vaults, or secure configuration management. Never log or transmit secrets."
        elif is_sensitive:
            return "Move secret to secure storage: environment variables (for dev), key vaults (AWS Secrets Manager, Azure Key Vault), or encrypted config files with restricted permissions."
        else:
            return "Replace hardcoded value with dynamic configuration: environment variables, config files, or key management systems."

def disasm_for_addr(disasm: list, addr: str) -> str:
    for instr in disasm:
        if instr.get("address") == addr:
            return instr.get("instruction", "")
    return ""
