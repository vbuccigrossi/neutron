# detection_modules/deprecated_function.py
from .base_module import DetectionModule
from z3 import Solver, sat

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer
)

class DeprecatedFunctionDetector(DetectionModule):
    # Comprehensive list of known bad/deprecated/exploitable functions
    BAD_FUNCTIONS = {
        # String functions (buffer overflow risks)
        "strcpy": ("HIGH", "Use strncpy or strlcpy instead"),
        "strcat": ("HIGH", "Use strncat or strlcat instead"),
        "gets": ("CRITICAL", "Use fgets instead"),
        "sprintf": ("HIGH", "Use snprintf instead"),
        "vsprintf": ("HIGH", "Use vsnprintf instead"),
        "strncat": ("MEDIUM", "Can truncate; use strlcat if available"),
        "strncpy": ("MEDIUM", "Can truncate; use strlcpy if available"),
        
        # Memory functions (overflow or misuse risks)
        "memcpy": ("MEDIUM", "Ensure size checks; consider memcpy_s"),
        "memmove": ("MEDIUM", "Ensure size checks; consider memmove_s"),
        "bcopy": ("HIGH", "Deprecated; use memmove instead"),
        
        # Temp file functions (race conditions, predictability)
        "mktemp": ("CRITICAL", "Use mkstemp or tmpfile instead"),
        "tmpnam": ("CRITICAL", "Use tmpfile or mkstemp instead"),
        "tempnam": ("HIGH", "Use mkstemp instead"),
        
        # Input functions (unbounded input risks)
        "scanf": ("HIGH", "Use fscanf with length limits or fgets"),
        "sscanf": ("HIGH", "Use sscanf_s or length-limited alternatives"),
        "vscanf": ("HIGH", "Use vfscanf with limits"),
        "vsscanf": ("HIGH", "Use vsscanf_s or limits"),
        
        # Random number generation (predictability)
        "rand": ("MEDIUM", "Use arc4random or random instead"),
        "srand": ("MEDIUM", "Use arc4random or srandom instead"),
        
        # Process/execution (command injection risks)
        "system": ("CRITICAL", "Use exec family with sanitized input"),
        "popen": ("HIGH", "Use posix_spawn or fork/exec with care"),
        "execl": ("MEDIUM", "Ensure args are sanitized"),
        "execle": ("MEDIUM", "Ensure args are sanitized"),
        "execlp": ("MEDIUM", "Ensure args are sanitized"),
        
        # Old crypto/hash functions (weak security)
        "crypt": ("HIGH", "Use modern crypto like bcrypt or Argon2"),
        "md5": ("HIGH", "Use SHA-256 or stronger"),
        "sha1": ("HIGH", "Use SHA-256 or stronger"),
        
        # Misc deprecated or dangerous
        "atoi": ("MEDIUM", "Use strtol for error handling"),
        "atol": ("MEDIUM", "Use strtol for error handling"),
        "atof": ("MEDIUM", "Use strtod for error handling"),
        "rewind": ("LOW", "Use fseek for clarity"),
        "setjmp": ("MEDIUM", "Avoid if possible; use exceptions or structured control"),
        "longjmp": ("MEDIUM", "Avoid if possible; use exceptions"),
        "realpath": ("HIGH", "Use canonicalize_file_name or safer path handling"),
        "getwd": ("CRITICAL", "Use getcwd instead"),
        "getpass": ("HIGH", "Use termios for secure input")
    }

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.65)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])

        for call in calls:
            target = call.get("target", "")
            if target in self.BAD_FUNCTIONS:
                severity, advice = self.BAD_FUNCTIONS[target]
                call_addr = call.get("address", "")
                self._add_potential_finding(func_name, call_addr, target, severity, advice)

    def _add_potential_finding(self, func_name, addr, func_name_called, severity, advice):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, func_name_called, severity, advice))

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        # No solver check needed—presence of function is enough
        if hasattr(self, "_potential_findings"):
            for f_name, addr, func_name_called, severity, advice in self._potential_findings:
                if f_name != func_name:
                    continue
                
                message = f"Use of deprecated or unsafe function '{func_name_called}' ({advice})"
                finding_key = (func_name, addr, func_name_called)
                context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                if finding_key not in reported:
                    findings.append({
                        "function": func_name,
                        "vulnerability": "Deprecated Function",
                        "message": message,
                        "severity": severity,
                        "address": addr,
                        "file": options.get("binary_path", "N/A"),
                        "context": context
                    })
                    reported.add(finding_key)
            del self._potential_findings  # Clean up

        return findings
