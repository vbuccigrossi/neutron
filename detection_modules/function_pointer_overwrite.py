# detection_modules/function_pointer_overwrite.py
from .base_module import DetectionModule
from z3 import Solver, Int, Bool, sat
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

class FunctionPointerOverwriteDetector(DetectionModule):
    WRITE_FUNCTIONS = {
        "memcpy", "memmove", "strcpy", "strncpy", "sprintf", "snprintf", "strcat", "strncat",
        "fread", "recv", "read"  # Input ops that write
    }
    INPUT_SOURCES = {
        "getenv", "getopt", "argv", "argc", "read", "fread", "recv", "recvfrom", "scanf", "fscanf", "sscanf",
        "SSL_read", "BIO_read"
    }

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
        variables = func.get("variables", {})
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Identify function pointers
        func_ptrs = {}
        for var_name, var_info in variables.items():
            var_type = var_info.get("type", "")
            if "(*" in var_type or "function" in var_type.lower():  # e.g., void (*f)() or function ptr syntax
                func_ptrs[var_name] = var_info.get("address", None)

        for call in calls:
            if call.get("target", "") in {"dlsym", "GetProcAddress"}:  # Dynamic function ptrs
                addr = call.get("address", "")
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    func_ptrs[ptr] = addr

        # Step 2: Track tainted inputs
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

        # Step 3: Detect writes that could overwrite function pointers
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.WRITE_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if len(args) < 2:
                    continue
                
                dest = args[0]  # Destination buffer
                size = int(args[2]) if target in {"memcpy", "memmove", "strncpy", "strncat"} and len(args) > 2 and args[2].isdigit() else None
                is_tainted = any(arg in tainted_vars for arg in args[1:])  # Source is tainted
                
                for ptr_name, ptr_addr in func_ptrs.items():
                    if self._can_overlap(dest, ptr_name, mem_accesses, disasm, call_addr):
                        # Model memory overlap
                        dest_addr = Int(f"{func_name}_{call_addr}_dest")
                        ptr_addr_var = Int(f"{func_name}_{call_addr}_ptr")
                        overlap = Bool(f"{func_name}_{call_addr}_overlap")
                        solver.add(dest_addr >= 0)
                        solver.add(ptr_addr_var >= 0)
                        if size:
                            solver.add(overlap == ((dest_addr <= ptr_addr_var) & (dest_addr + size > ptr_addr_var)))
                        else:
                            solver.add(overlap == (dest_addr == ptr_addr_var))  # Conservative without size
                        
                        self._add_potential_finding(func_name, call_addr, target, ptr_name, dest, is_tainted)

        # Step 4: Check array/index writes
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            if "=" in operand and "[" in operand:
                dest = operand.split("=")[0].strip()
                for ptr_name in func_ptrs:
                    if ptr_name in dest:
                        is_tainted = any(t in operand.split("=")[1] for t in tainted_vars)
                        if not self._check_bounds(disasm, addr, dest):
                            self._add_potential_finding(func_name, addr, "array_write", ptr_name, dest, is_tainted)

    def _add_potential_finding(self, func_name, addr, write_op, ptr_name, dest, is_tainted):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, write_op, ptr_name, dest, is_tainted))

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

    def _can_overlap(self, dest: str, ptr_name: str, mem_accesses: list, disasm: list, call_addr: str) -> bool:
        """Check if dest could overlap with ptr_name in memory."""
        for access in mem_accesses:
            operand = access.get("operand", "")
            if dest in operand and ptr_name in operand:
                return True
        # Heuristic: same var or adjacent in disasm
        for instr in disasm:
            if instr.get("address", "") == call_addr:
                idx = disasm.index(instr)
                for j in range(max(0, idx - 10), min(len(disasm), idx + 10)):
                    if ptr_name in disasm[j].get("instruction", "") and dest in disasm[j].get("instruction", ""):
                        return True
        return dest == ptr_name  # Direct match as fallback

    def _check_bounds(self, disasm: list, write_addr: str, dest: str) -> bool:
        """Check if array access has bounds checking."""
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == write_addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if dest.split("[")[0] in prev and ("CMP" in prev or "TEST" in prev):
                        next_instr = disasm[j + 1].get("instruction", "").upper()
                        if "J" in next_instr:
                            return True
        return False

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, write_op, ptr_name, dest, is_tainted in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    overlap = Bool(f"{func_name}_{addr}_overlap")
                    message = f"Function pointer overwrite: '{ptr_name}' potentially overwritten by {write_op} to '{dest}'"
                    severity = "HIGH"
                    
                    if is_tainted:
                        message += " (tainted input)"
                        severity = "CRITICAL"
                    if overlap in model and model.eval(overlap, model_completion=True):
                        message += " (memory overlap confirmed)"
                        severity = "CRITICAL" if is_tainted else "HIGH"
                    
                    finding_key = (func_name, addr, ptr_name)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Function Pointer Overwrite",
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
