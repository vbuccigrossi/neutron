# detection_modules/use_after_free.py
from .base_module import DetectionModule
from z3 import Solver, Int, Bool, And, Or, sat
import logging
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer
)

# Set up logging for debugging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class UseAfterFreeDetector(DetectionModule):
    FREE_FUNCTIONS = {
        "free", "cfree",  # Standard C
        "delete", "delete[]",  # C++
        "_free_dbg", "_cfree_dbg"  # Debug variants
    }

    def __init__(self):
        """Initialize use-after-free detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Track pointer states: {var_name: (ptr_val, is_freed_var, freed_addr)}
        pointer_states = {}
        
        # Step 1: Identify free calls and mark pointers as freed
        for call in calls:
            target = call.get("target", "")
            if target in self.FREE_FUNCTIONS:
                call_addr = call.get("address", "")
                args = self._get_call_args(disasm, call_addr)
                
                if not args:
                    logger.debug(f"No args found for {target} at {call_addr} in {func_name}")
                    continue
                
                freed_arg = args[0]  # Pointer being freed
                is_tainted = freed_arg in tainted_params or freed_arg in variables
                
                ptr_val = Int(f"{func_name}_{freed_arg}_ptr")
                is_freed = Bool(f"{func_name}_{call_addr}_freed_{freed_arg}")
                
                solver.add(ptr_val != 0)  # Non-null pointer
                solver.add(is_freed == True)  # Mark as freed
                
                if freed_arg not in pointer_states:
                    pointer_states[freed_arg] = (ptr_val, is_freed, call_addr)
                else:
                    pointer_states[freed_arg] = (ptr_val, is_freed, call_addr)  # Update latest free

                # Step 2: Check aliases before this free
                for access in mem_accesses:
                    operand = access.get("operand", "")
                    access_addr = access.get("address", "")
                    if freed_arg in operand and "MOV" in disasm_for_addr(disasm, access_addr) and access_addr < call_addr:
                        alias = self._extract_alias(operand)
                        if alias and alias not in pointer_states:
                            pointer_states[alias] = (ptr_val, is_freed, call_addr)

        # Step 3: Check for use after free
        for access in mem_accesses:
            operand = access.get("operand", "")
            access_addr = access.get("address", "")
            instr = disasm_for_addr(disasm, access_addr).upper()
            
            # Look for dereferences (e.g., [ptr], ptr->field)
            if ("[" in operand or "->" in operand or "MOV" in instr or "CMP" in instr) and access_addr:
                for ptr_name, (ptr_val, is_freed, freed_addr) in pointer_states.items():
                    if ptr_name in operand and access_addr > freed_addr:
                        # Check if pointer is still freed (no reallocation)
                        reallocated = False
                        for call in calls:
                            if (call.get("address", "") > freed_addr and 
                                call.get("address", "") < access_addr and 
                                call.get("target", "") in {"malloc", "calloc", "realloc", "new"}):
                                new_args = self._get_call_args(disasm, call.get("address", ""))
                                if new_args and ptr_name in new_args:
                                    reallocated = True
                                    solver.add(is_freed == False)
                                    break
                        
                        if not reallocated:
                            use_type = "write" if "MOV" in instr and operand.startswith(ptr_name) else "read"
                            self._add_potential_finding(func_name, access_addr, ptr_name, use_type, freed_addr)

        # Step 4: Check loops for repeated use after free
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                for access in mem_accesses:
                    access_addr = access.get("address", "")
                    if access_addr > instr.get("address", ""):
                        operand = access.get("operand", "")
                        for ptr_name, (ptr_val, is_freed, freed_addr) in pointer_states.items():
                            if ptr_name in operand and access_addr > freed_addr:
                                self._add_potential_finding(func_name, access_addr, ptr_name, "use in loop", freed_addr)

    def _add_potential_finding(self, func_name, addr, ptr_name, use_type, freed_addr):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr_name, use_type, freed_addr))

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):
                        try:
                            arg = prev.split(", ")[1].strip()
                            args.append(arg)
                        except IndexError:
                            pass
                    elif "CALL" in prev:
                        break
        args = args[::-1]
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
                for f_name, addr, ptr_name, use_type, freed_addr in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    ptr_val = Int(f"{func_name}_{ptr_name}_ptr")
                    is_freed = Bool(f"{func_name}_{freed_addr}_freed_{ptr_name}")
                    
                    if (ptr_val in model and is_freed in model and 
                        model.eval(is_freed, model_completion=True)):
                        message = f"Use-after-free of pointer '{ptr_name}' ({use_type}) after free at {freed_addr}"
                        finding_key = (func_name, addr, ptr_name)
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        if finding_key not in reported:
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Use After Free",
                                "message": message,
                                "severity": "CRITICAL",  # Always critical due to exploitation risk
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
