# detection_modules/insecure_library_loading.py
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

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class InsecureDynamicLibraryLoadingDetector(DetectionModule):
    LOAD_FUNCTIONS = {
        "dlopen", "dlsym", "LoadLibrary", "LoadLibraryEx", "LoadModule"  # Dynamic loading funcs
    }
    PATH_SOURCES = {
        "getenv", "getopt", "argv", "argc", "read", "fread", "recv", "recvfrom", "scanf", "fscanf", "sscanf",
        "SSL_read", "BIO_read"  # Sources of user/env input
    }
    SAFE_PATTERNS = {
        r"^/",  # Absolute UNIX path
        r"^[A-Za-z]:\\",  # Absolute Windows path
        r"^\\",  # UNC path
    }

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        strings = func.get("strings", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Track tainted inputs and env vars
        tainted_vars = set(tainted_params)
        for call in calls:
            if call.get("target", "") in self.PATH_SOURCES:
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                dest = self._get_assigned_var(disasm, addr)
                if dest:
                    tainted_vars.add(dest)
                    if call.get("target", "") == "getenv" and args and "LD_LIBRARY_PATH" in args[0]:
                        tainted_vars.add("LD_LIBRARY_PATH")

        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest, src = dest.strip(), src.strip()
                if any(t in src for t in tainted_vars):
                    tainted_vars.add(dest)

        # Step 2: Detect library loading calls
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.LOAD_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue
                
                path_arg = args[0]  # First arg is typically the path
                is_tainted = path_arg in tainted_vars
                is_relative = not any(re.search(pattern, path_arg) for pattern in self.SAFE_PATTERNS)
                
                # Check if path is hardcoded in strings
                hardcoded_path = None
                for s in strings:
                    if s.get("string", "") in path_arg:
                        hardcoded_path = s.get("string", "")
                        is_relative = not any(re.search(pattern, hardcoded_path) for pattern in self.SAFE_PATTERNS)
                        break
                
                # Model the load
                path_val = String(f"{func_name}_{call_addr}_path")
                solver.add(path_val == (hardcoded_path or path_arg))
                insecure = Bool(f"{func_name}_{call_addr}_insecure")
                solver.add(insecure == (is_tainted or is_relative))
                
                if is_tainted or is_relative:
                    self._add_potential_finding(func_name, call_addr, path_arg, is_tainted, is_relative)

        # Step 3: Check constructed paths in loops or buffers
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for call in calls:
                    call_addr = call.get("address", "")
                    if call_addr > loop_addr and call.get("target", "") in self.LOAD_FUNCTIONS:
                        args = self._get_call_args(disasm, call_addr)
                        if args and any(t in args[0] for t in tainted_vars):
                            self._add_potential_finding(func_name, call_addr, args[0], True, False)

    def _add_potential_finding(self, func_name, addr, path, is_tainted, is_relative):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, path, is_tainted, is_relative))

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
                for f_name, addr, path, is_tainted, is_relative in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    insecure = Bool(f"{func_name}_{addr}_insecure")
                    message = f"Insecure dynamic library load: '{path}'"
                    severity = "MEDIUM"
                    
                    if insecure in model and model.eval(insecure, model_completion=True):
                        if is_tainted:
                            message += " (tainted input increases exploitability)"
                            severity = "CRITICAL"
                        elif is_relative:
                            message += " (relative path may be hijacked)"
                            severity = "HIGH"
                        
                        finding_key = (func_name, addr, path)
                        if finding_key not in reported:
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Insecure Dynamic Library Loading",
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
