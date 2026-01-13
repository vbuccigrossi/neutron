# detection_modules/hardcoded_resource.py
from .base_module import DetectionModule
from z3 import Solver, Bool, sat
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

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class HardcodedResourceDetector(DetectionModule):
    RISKY_FUNCTIONS = {
        # File ops
        "open", "fopen", "read", "write", "unlink", "rename", "chmod", "chown", "stat", "lstat",
        # Exec-related
        "system", "exec", "execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe", "popen",
        # Syscalls
        "ioctl", "mmap", "mprotect"
    }
    INPUT_SOURCES = {
        "getenv", "getopt", "argv", "argc", "read", "fread", "recv", "recvfrom", "scanf", "fscanf", "sscanf",
        "SSL_read", "BIO_read"
    }
    SANITIZATION_FUNCTIONS = {"realpath", "canonicalize_file_name", "getcwd"}  # Path safety
    WRITABLE_PATHS = {"/tmp", "/var/tmp", "/dev/shm"}  # Common hijack targets

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.65)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Track tainted inputs (e.g., PATH env)
        tainted_vars = set(tainted_params)
        for call in calls:
            if call.get("target", "") in self.INPUT_SOURCES:
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                dest = self._get_assigned_var(disasm, addr)
                if dest:
                    tainted_vars.add(dest)

        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest = dest.strip()
                src = src.strip()
                if any(t in src for t in tainted_vars):
                    tainted_vars.add(dest)

        # Step 2: Detect hardcoded resources
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.RISKY_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue
                
                resource = args[0]  # Typically the path/filename
                is_hardcoded = (re.match(r'^[/"][\w/.-]+$', resource) or 
                               any(p in resource.lower() for p in self.WRITABLE_PATHS))
                
                if is_hardcoded:
                    is_tainted = resource in tainted_vars
                    is_writable = any(p in resource.lower() for p in self.WRITABLE_PATHS)
                    sanitized = self._check_sanitization(disasm, call_addr, resource, calls)
                    checked = self._check_error_handling(disasm, call_addr)
                    
                    # Model hijack feasibility
                    hijackable = Bool(f"{func_name}_{call_addr}_hijack")
                    solver.add(hijackable == (is_writable or is_tainted))
                    
                    if not sanitized or is_writable or is_tainted:
                        self._add_potential_finding(func_name, call_addr, target, resource, 
                                                  is_tainted, is_writable, not sanitized, not checked)

        # Step 3: Check inline string literals
        for instr in disasm:
            instr_text = instr.get("instruction", "").upper()
            addr = instr.get("address", "")
            if "MOV" in instr_text or "LEA" in instr_text:
                match = re.search(r'["/]([\w/.-]+)', instr_text)
                if match:
                    resource = match.group(0)
                    if any(p in resource.lower() for p in self.WRITABLE_PATHS):
                        for call in calls:
                            if (call.get("address", "") > addr and 
                                call.get("target", "") in self.RISKY_FUNCTIONS and 
                                resource in self._get_call_args(disasm, call.get("address", ""))):
                                self._add_potential_finding(func_name, call.get("address", ""), call.get("target", ""), 
                                                          resource, False, True, False, False)

    def _add_potential_finding(self, func_name, addr, func, resource, is_tainted, is_writable, not_sanitized, no_error_check):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, func, resource, is_tainted, is_writable, not_sanitized, no_error_check))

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

    def _check_sanitization(self, disasm: list, call_addr: str, resource: str, calls: list) -> bool:
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == call_addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if resource in prev and "CALL" in prev:
                        for call in calls:
                            if (call.get("address", "") == disasm[j].get("address", "") and 
                                call.get("target", "") in self.SANITIZATION_FUNCTIONS):
                                return True
        return False

    def _check_error_handling(self, disasm: list, call_addr: str) -> bool:
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == call_addr:
                for j in range(i, min(i + 10, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "CMP" in next_instr and "RAX" in next_instr:
                        next_jump = disasm[j + 1].get("instruction", "").upper()
                        if "J" in next_jump:
                            return True
        return False

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for (f_name, addr, func, resource, is_tainted, is_writable, not_sanitized, no_error_check) in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    hijackable = Bool(f"{func_name}_{addr}_hijack")
                    message = f"Hardcoded resource vulnerability: {func} uses '{resource}'"
                    severity = "MEDIUM"
                    
                    if is_tainted:
                        message += " (tainted input)"
                        severity = "HIGH"
                    if is_writable:
                        message += " (writable path)"
                        severity = "HIGH" if not is_tainted else "CRITICAL"
                    if not_sanitized:
                        message += " (unsanitized)"
                        severity = "HIGH" if not (is_tainted or is_writable) else "CRITICAL"
                    if no_error_check:
                        message += " (no error handling)"
                        severity = "HIGH" if not (is_tainted or is_writable or not_sanitized) else "CRITICAL"
                    if model.eval(hijackable, model_completion=True):
                        message += " (hijackable)"
                        severity = "CRITICAL"
                    
                    finding_key = (func_name, addr, resource)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Hardcoded Resource",
                            "message": message,
                            "severity": severity,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context
                        })
                        reported.add(finding_key)
                del self._potential_findings

        return findings

def disasm_for_addr(disasm: list, addr: str) -> str:
    for instr in disasm:
        if instr.get("address") == addr:
            return instr.get("instruction", "")
    return ""
