# detection_modules/insecure_temp_file.py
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

class InsecureTempFileDetector(DetectionModule):
    TEMP_FILE_FUNCTIONS = {
        "tmpnam", "tmpnam_r", "tempnam", "mktemp", "mkstemp", "mkdtemp",  # Temp file creators
        "open", "fopen", "creat"  # Generic file ops
    }
    DEPRECATED_TEMP_FUNCTIONS = {"tmpnam", "tmpnam_r", "tempnam", "mktemp"}  # Known insecure
    SAFE_FLAGS = {"O_EXCL", "O_CREAT"}  # Required for safe temp files
    INPUT_SOURCES = {
        "getenv", "getopt", "argv", "argc", "read", "fread", "recv", "recvfrom", "scanf", "fscanf", "sscanf",
        "SSL_read", "BIO_read"
    }
    CLEANUP_FUNCTIONS = {"unlink", "remove"}

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.7)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Track tainted inputs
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

        # Step 2: Detect temp file usage
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.TEMP_FILE_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue
                
                filename = args[0]
                is_temp = (target in self.DEPRECATED_TEMP_FUNCTIONS or
                          target in {"mkstemp", "mkdtemp"} or
                          "/tmp" in filename.lower() or "temp" in filename.lower())
                
                if is_temp:
                    is_tainted = filename in tainted_vars
                    is_deprecated = target in self.DEPRECATED_TEMP_FUNCTIONS
                    safe_flags = False
                    if target in {"open", "creat"} and len(args) > 1:
                        flags = args[1].upper()
                        safe_flags = all(f in flags for f in self.SAFE_FLAGS)
                    
                    # Check cleanup
                    cleaned = False
                    for cleanup_call in calls:
                        if (cleanup_call.get("target", "") in self.CLEANUP_FUNCTIONS and
                            cleanup_call.get("address", "") > call_addr and
                            filename in self._get_call_args(disasm, cleanup_call.get("address", ""))):
                            cleaned = True
                            break
                    
                    # Check error handling
                    checked = self._check_error_handling(disasm, call_addr)
                    
                    # Model race condition
                    race_possible = Bool(f"{func_name}_{call_addr}_race")
                    solver.add(race_possible == (not safe_flags or is_deprecated or is_tainted))
                    
                    # Flag issues
                    if is_deprecated or not safe_flags or is_tainted or not cleaned or not checked:
                        self._add_potential_finding(func_name, call_addr, target, filename, 
                                                  is_tainted, is_deprecated, not safe_flags, not cleaned, not checked)

    def _add_potential_finding(self, func_name, addr, func, filename, is_tainted, is_deprecated, no_safe_flags, no_cleanup, no_error_check):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, func, filename, is_tainted, is_deprecated, no_safe_flags, no_cleanup, no_error_check))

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
                for (f_name, addr, func, filename, is_tainted, is_deprecated, no_safe_flags, no_cleanup, no_error_check) in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    race_possible = Bool(f"{func_name}_{addr}_race")
                    message = f"Insecure temp file usage: {func} with '{filename}'"
                    severity = "MEDIUM"
                    
                    if is_deprecated:
                        message += " (deprecated function)"
                        severity = "HIGH"
                    if is_tainted:
                        message += " (tainted input)"
                        severity = "HIGH" if not is_deprecated else "CRITICAL"
                    if no_safe_flags:
                        message += " (missing O_EXCL|O_CREAT flags)"
                        severity = "HIGH" if not (is_deprecated or is_tainted) else "CRITICAL"
                    if no_cleanup:
                        message += " (no cleanup)"
                        severity = "HIGH" if not (is_deprecated or is_tainted or no_safe_flags) else "CRITICAL"
                    if no_error_check:
                        message += " (no error handling)"
                        severity = "HIGH" if not (is_deprecated or is_tainted or no_safe_flags or no_cleanup) else "CRITICAL"
                    if (is_tainted or no_safe_flags) and model.eval(race_possible, model_completion=True):
                        message += " (exploitable race condition)"
                        severity = "CRITICAL"
                    
                    finding_key = (func_name, addr, func)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Insecure Temp File",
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
