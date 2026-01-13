# detection_modules/path_traversal.py
from .base_module import DetectionModule
from z3 import Solver, String, Bool, sat
import re
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer
)

import logging

# Set up logging for debugging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class PathTraversalDetector(DetectionModule):
    PATH_FUNCTIONS = {
        # File opening/reading/writing
        "open", "fopen", "freopen", "fdopen", "openat",
        "read", "write", "pread", "pwrite",
        
        # File status/info
        "stat", "lstat", "fstat", "statvfs", "fstatvfs",
        "access", "faccessat", "chmod", "chown", "lchown",
        
        # Directory ops
        "chdir", "mkdir", "rmdir", "unlink", "link", "symlink",
        "opendir", "readdir", "closedir",
        
        # Path resolution
        "realpath", "readlink", "getcwd", "getwd",
        
        # Process/execution with paths
        "execv", "execve", "execvp", "execvpe",
        "system", "popen"
    }

    SANITIZATION_FUNCTIONS = {"realpath", "canonicalize_file_name"}

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Track path arguments and their construction
        path_args = {}
        
        # Step 1: Scan for path-related calls
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            args = self._get_call_args(disasm, call_addr)
            
            if target in self.PATH_FUNCTIONS:
                if not args:
                    logger.debug(f"No args found for {target} at {call_addr} in {func_name}")
                    continue
                
                # Path arg is usually first (except exec variants)
                path_arg_idx = 0 if target not in {"execv", "execve", "execvp", "execvpe"} else 1
                if len(args) <= path_arg_idx:
                    continue
                path_arg = args[path_arg_idx]
                
                is_tainted = False
                path_content = None
                
                # Check taint and content
                if path_arg in tainted_params or path_arg in variables:
                    is_tainted = True
                elif path_arg.startswith('"') and path_arg.endswith('"'):
                    path_content = path_arg[1:-1]
                elif not path_arg.startswith('"'):
                    is_tainted = True  # Assume tainted if not a literal
                
                # Step 2: Analyze path construction
                if is_tainted:
                    path_var = String(f"{func_name}_{call_addr}_path")
                    solver.add(path_var != "")
                    # Check for traversal patterns
                    solver.add(Bool(f"{func_name}_{call_addr}_has_traversal"))
                    path_args[path_arg] = (call_addr, target, path_var)
                
                elif path_content:
                    if re.search(r'\.\./|\.\.', path_content) or path_content.startswith('/'):
                        self._add_potential_finding(func_name, call_addr, target, path_content, "literal path with traversal")

                # Step 3: Check string manipulation building the path
                for i, instr in enumerate(disasm):
                    if instr.get("address") == call_addr:
                        for j in range(max(0, i - 10), i):
                            prev = disasm[j]
                            if prev.get("target", "") in {"strcat", "strncat", "sprintf", "snprintf"}:
                                prev_args = self._get_call_args(disasm, prev.get("address", ""))
                                if prev_args and path_arg in prev_args[1:]:  # Source arg
                                    if prev_args[0] in tainted_params:
                                        self._add_potential_finding(func_name, call_addr, target, path_arg, "tainted path concatenation")

                # Step 4: Check sanitization
                sanitized = False
                for prior_call in calls:
                    if (prior_call.get("address", "") < call_addr and 
                        prior_call.get("target", "") in self.SANITIZATION_FUNCTIONS and
                        path_arg in self._get_call_args(disasm, prior_call.get("address", ""))):
                        sanitized = True
                        break
                if is_tainted and not sanitized:
                    self._add_potential_finding(func_name, call_addr, target, path_arg, "unsanitized tainted path")

            # Step 5: Check env vars
            if target == "getenv":
                if args and args[0] in {"PATH", "HOME", "TMPDIR"}:
                    for subsequent_call in calls:
                        if (subsequent_call.get("address", "") > call_addr and 
                            subsequent_call.get("target", "") in self.PATH_FUNCTIONS):
                            subsequent_args = self._get_call_args(disasm, subsequent_call.get("address", ""))
                            if subsequent_args and args[0] in subsequent_args:
                                self._add_potential_finding(func_name, subsequent_call.get("address", ""), 
                                                            subsequent_call.get("target", ""), args[0], "tainted env var path")

    def _add_potential_finding(self, func_name, addr, target, path_arg, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, target, path_arg, reason))

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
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
                for f_name, addr, target, path_arg, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    severity = "HIGH"
                    message = f"Potential path traversal in call to {target} with {reason} '{path_arg}'"
                    
                    if reason in {"literal path with traversal", "tainted env var path"}:
                        severity = "CRITICAL"
                    elif reason == "tainted path concatenation":
                        has_traversal = model.eval(Bool(f"{func_name}_{addr}_has_traversal"), model_completion=True)
                        if has_traversal:
                            severity = "CRITICAL"
                            message += " (may include traversal like ../)"
                    
                    finding_key = (func_name, addr, target, reason)
                    context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                    if finding_key not in reported:
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Path Traversal",
                            "message": message,
                            "severity": severity,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context
                        })
                        reported.add(finding_key)
                del self._potential_findings

        return findings
