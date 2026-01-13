# detection_modules/null_dereference.py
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

class NullDereferenceDetector(DetectionModule):
    ALLOC_FUNCTIONS = {"malloc", "calloc", "realloc", "strdup", "strndup"}  # Can return NULL
    DEREF_OPS = {"MOV", "CMP", "ADD", "SUB"}  # Ops that might dereference

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.7)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})

        # Step 1: Track pointers that could be NULL
        pointers = {}
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.ALLOC_FUNCTIONS:
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    pointers[ptr] = (addr, "alloc", True)  # Can be NULL on failure
        
        for var_name, var_info in variables.items():
            if "*" in var_info.get("type", "") and var_name in tainted_params:
                pointers[var_name] = (None, "param", True)  # Tainted params could be NULL

        # Step 2: Find dereferences
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()
            
            if ("[" in operand or "->" in operand) and any(op in instr for op in self.DEREF_OPS):
                var_match = re.search(r'(\w+)(?:\[|\->)', operand)
                if var_match:
                    ptr = var_match.group(1)
                    if ptr in pointers:
                        orig_addr, origin, can_be_null = pointers[ptr]
                        
                        # Model pointer nullability
                        ptr_val = Int(f"{func_name}_{addr}_ptr")
                        solver.add(can_be_null == (ptr_val == 0))
                        
                        # Check for NULL guard
                        guarded = self._check_null_guard(disasm, addr, ptr)
                        if not guarded:
                            self._add_potential_finding(func_name, addr, ptr, origin, ptr in tainted_params)

        # Step 3: Check function returns used directly
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target not in self.ALLOC_FUNCTIONS:  # Non-alloc returns
                ptr = self._get_assigned_var(disasm, call_addr)
                if ptr:
                    for access in mem_accesses:
                        access_addr = access.get("address", "")
                        if (access_addr > call_addr and 
                            ptr in access.get("operand", "") and 
                            ("[" in access.get("operand", "") or "->" in access.get("operand", ""))):
                            if not self._check_null_guard(disasm, access_addr, ptr):
                                self._add_potential_finding(func_name, access_addr, ptr, f"return from {target}", ptr in tainted_params)

        # Step 4: Check loops with dereferences
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for access in mem_accesses:
                    addr = access.get("address", "")
                    if addr > loop_addr and "[" in access.get("operand", ""):
                        var_match = re.search(r'(\w+)(?:\[)', access.get("operand", ""))
                        if var_match:
                            ptr = var_match.group(1)
                            if ptr in pointers and not self._check_null_guard(disasm, addr, ptr):
                                orig_addr, origin, _ = pointers[ptr]
                                self._add_potential_finding(func_name, addr, ptr, origin, ptr in tainted_params)

    def _add_potential_finding(self, func_name, addr, ptr, origin, is_tainted):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr, origin, is_tainted))

    def _get_assigned_var(self, disasm: list, call_addr: str) -> str:
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(i, min(i + 5, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "MOV" in next_instr and ("=" in next_instr or "," in next_instr):
                        return next_instr.split("=")[0].strip() if "=" in next_instr else next_instr.split(",")[0].strip()
        return None

    def _check_null_guard(self, disasm: list, deref_addr: str, ptr: str) -> bool:
        """Check for NULL test before dereference."""
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == deref_addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if ptr in prev and ("CMP" in prev or "TEST" in prev):
                        next_instr = disasm[j + 1].get("instruction", "").upper()
                        if "J" in next_instr:  # Conditional jump after NULL check
                            return True
        return False

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, ptr, origin, is_tainted in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    ptr_val = Int(f"{func_name}_{addr}_ptr")
                    message = f"NULL pointer dereference: '{ptr}' from {origin} dereferenced without NULL check"
                    severity = "HIGH" if is_tainted else "MEDIUM"
                    
                    if ptr_val in model and model.eval(ptr_val == 0, model_completion=True):
                        if is_tainted:
                            message += " (tainted input increases exploitability)"
                            severity = "CRITICAL"
                    
                    finding_key = (func_name, addr, ptr)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "NULL Dereference",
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
