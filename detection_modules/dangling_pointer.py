# detection_modules/dangling_pointer.py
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

class DanglingPointerDetector(DetectionModule):
    ALLOC_FUNCTIONS = {"malloc", "calloc", "realloc", "new"}  # Heap allocators
    FREE_FUNCTIONS = {"free", "delete"}  # Heap deallocators
    READ_OPS = {"MOV", "CMP", "TEST", "LEA"}  # Read operations
    WRITE_OPS = {"MOV", "STORE"}  # Write operations

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        variables = func.get("variables", {})
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Track heap pointers
        pointers = {}  # ptr -> (alloc_addr, free_addr, is_tainted)
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.ALLOC_FUNCTIONS:
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    pointers[ptr] = (addr, None, ptr in tainted_params)
            elif target in self.FREE_FUNCTIONS:
                args = self._get_call_args(disasm, addr)
                if args and args[0] in pointers:
                    alloc_addr, _, is_tainted = pointers[args[0]]
                    pointers[args[0]] = (alloc_addr, addr, is_tainted)

        # Step 2: Track stack pointers going out of scope
        stack_vars = {}
        ret_addrs = [instr.get("address", "") for instr in disasm if "RET" in instr.get("instruction", "").upper()]
        for var_name, var_info in variables.items():
            if "stack" in var_info.get("attributes", []) and "*" in var_info.get("type", ""):
                stack_vars[var_name] = False  # False = in scope

        # Step 3: Detect dangling uses
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()

            # Heap dangling check
            for ptr, (alloc_addr, free_addr, is_tainted) in pointers.items():
                if free_addr and addr > free_addr and ptr in operand:
                    if any(op in instr for op in self.READ_OPS + self.WRITE_OPS):
                        solver.add(Bool(f"{func_name}_{addr}_dangling") == True)
                        self._add_potential_finding(func_name, addr, ptr, "heap", is_tainted)

            # Stack dangling check
            for var in stack_vars:
                if var in operand and any(addr > ret for ret in ret_addrs):
                    if any(op in instr for op in self.READ_OPS + self.WRITE_OPS):
                        solver.add(Bool(f"{func_name}_{addr}_dangling") == True)
                        self._add_potential_finding(func_name, addr, var, "stack", var in tainted_params)

        # Step 4: Check pointer aliases and reassignments
        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest, src = dest.strip(), src.strip()
                if src in pointers and pointers[src][1]:  # Freed pointer
                    pointers[dest] = pointers[src]  # Propagate dangling state
                elif src in stack_vars and any(addr > ret for ret in ret_addrs):
                    stack_vars[dest] = True  # Mark as dangling

        # Step 5: Check loops for repeated dangling use
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for access in mem_accesses:
                    addr = access.get("address", "")
                    if addr > loop_addr:
                        operand = access.get("operand", "")
                        for ptr, (alloc_addr, free_addr, is_tainted) in pointers.items():
                            if free_addr and addr > free_addr and ptr in operand:
                                self._add_potential_finding(func_name, addr, ptr, "heap-loop", is_tainted)

    def _add_potential_finding(self, func_name, addr, ptr, ptr_type, is_tainted):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr, ptr_type, is_tainted))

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
                for f_name, addr, ptr, ptr_type, is_tainted in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    dangling = Bool(f"{func_name}_{addr}_dangling")
                    message = f"Dangling pointer: '{ptr}' used after {ptr_type} free/scope exit"
                    severity = "HIGH" if is_tainted else "MEDIUM"
                    
                    if dangling in model and model.eval(dangling, model_completion=True):
                        if is_tainted:
                            message += " (tainted input increases exploitability)"
                            severity = "CRITICAL"
                        
                        finding_key = (func_name, addr, ptr)
                        if finding_key not in reported:
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Dangling Pointer",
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
