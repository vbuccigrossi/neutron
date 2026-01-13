# detection_modules/double_free.py
from .base_module import DetectionModule
from z3 import Solver, Int, Bool, And, Or, sat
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

class DoubleFreeDetector(DetectionModule):
    FREE_FUNCTIONS = {
        "free", "cfree",  # Standard C
        "delete", "delete[]",  # C++
        "_free_dbg", "_cfree_dbg"  # Debug variants
    }

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        pointer_states = {}
        
        for call in calls:
            target = call.get("target", "")
            if target in self.FREE_FUNCTIONS:
                call_addr = call.get("address", "")
                args = self._get_call_args(disasm, call_addr)
                
                if not args:
                    logger.debug(f"No args found for {target} at {call_addr} in {func_name}")
                    continue  # Skip if we can’t find the freed pointer
                
                freed_arg = args[0]  # First arg is the pointer
                is_tainted = freed_arg in tainted_params or freed_arg in variables
                
                ptr_val = Int(f"{func_name}_{call_addr}_ptr_{freed_arg}")
                is_freed = Bool(f"{func_name}_{call_addr}_freed_{freed_arg}")
                
                solver.add(ptr_val != 0)  # Non-zero pointer
                solver.add(is_freed == True)  # Freed here
                
                if freed_arg in pointer_states:
                    prev_addr, prev_freed = pointer_states[freed_arg]
                    solver.add(Or(ptr_val != prev_addr, prev_freed == False))
                    self._add_potential_finding(func_name, call_addr, freed_arg, target, "double free of same pointer")
                else:
                    pointer_states[freed_arg] = (ptr_val, is_freed)

                for access in mem_accesses:
                    operand = access.get("operand", "")
                    access_addr = access.get("address", "")
                    if freed_arg in operand and "MOV" in disasm_for_addr(disasm, access_addr) and access_addr < call_addr:
                        alias = self._extract_alias(operand)
                        if alias and alias in pointer_states:
                            prev_addr, prev_freed = pointer_states[alias]
                            solver.add(Or(ptr_val != prev_addr, prev_freed == False))
                            self._add_potential_finding(func_name, call_addr, freed_arg, target, "double free via alias")

                for subsequent_call in calls:
                    if subsequent_call.get("address", "") > call_addr and subsequent_call.get("target", "") in {"malloc", "calloc", "realloc", "new"}:
                        new_args = self._get_call_args(disasm, subsequent_call.get("address", ""))
                        if new_args and freed_arg in new_args:
                            solver.add(is_freed == False)  # Reset if reallocated

        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                for call in calls:
                    if call.get("target", "") in self.FREE_FUNCTIONS and call.get("address", "") > instr.get("address", ""):
                        args = self._get_call_args(disasm, call.get("address", ""))
                        if not args:
                            continue
                        freed_arg = args[0]
                        ptr_val = Int(f"{func_name}_{call.get('address', '')}_ptr_{freed_arg}")
                        self._add_potential_finding(func_name, call.get("address", ""), freed_arg, call.get("target", ""), "double free in loop")

    def _add_potential_finding(self, func_name, addr, ptr_name, target, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr_name, target, reason))

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        args = []
        # Expand search window to 10 instructions and look for common arg-passing patterns
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):  # Common arg setup
                        try:
                            arg = prev.split(", ")[1].strip()
                            args.append(arg)
                        except IndexError:
                            pass
                    elif "CALL" in prev:  # Stop at previous call
                        break
        args = args[::-1]  # Reverse for arg order
        logger.debug(f"Args for call at {call_addr}: {args}")
        return args

    def _extract_alias(self, operand: str) -> str:
        if "=" in operand:
            parts = operand.split("=")
            return parts[0].strip() if parts[0].strip() else None
        return None

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, ptr_name, target, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    ptr_val = Int(f"{func_name}_{addr}_ptr_{ptr_name}")
                    is_freed = Bool(f"{func_name}_{addr}_freed_{ptr_name}")
                    
                    if ptr_val in model and is_freed in model and model.eval(is_freed, model_completion=True):
                        double_free = False
                        for prev_finding in self._potential_findings:
                            if (prev_finding[0] == func_name and prev_finding[1] < addr and 
                                prev_finding[2] == ptr_name and prev_finding[4] != "reallocated"):
                                prev_freed = Bool(f"{func_name}_{prev_finding[1]}_freed_{ptr_name}")
                                if model.eval(prev_freed, model_completion=True):
                                    double_free = True
                                    break
                        
                        if double_free:
                            message = f"Double free of pointer '{ptr_name}' in call to {target} ({reason})"
                            finding_key = (func_name, addr, ptr_name)
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            if finding_key not in reported:
                                findings.append({
                                    "function": func_name,
                                    "vulnerability": "Double Free",
                                    "message": message,
                                    "severity": "CRITICAL",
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
