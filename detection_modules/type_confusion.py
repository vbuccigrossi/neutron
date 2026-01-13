# detection_modules/type_confusion.py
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

class TypeConfusionDetector(DetectionModule):
    TYPE_SIZES = {
        "char": 1, "short": 2, "int": 4, "long": 8, "float": 4, "double": 8,
        "pointer": 8  # Assuming 64-bit
    }
    CAST_INDICATORS = {"MOV", "LEA", "MOVZX", "MOVSX"}  # Instructions hinting at casts
    ACCESS_FUNCTIONS = {"memcpy", "memmove", "strcpy", "strncpy", "memcmp"}  # Type-sensitive ops

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.7)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def _extract_type(self, var_type: str) -> str:
        """Extract base type (e.g., 'char *' -> 'char', 'struct foo' -> 'struct')."""
        var_type = var_type.strip()
        if "*" in var_type:
            return var_type.split("*")[0].strip()
        if "struct" in var_type:
            return "struct"
        return var_type.split()[0] if var_type else "unknown"

    def _get_type_size(self, type_name: str) -> int:
        """Estimate type size based on name."""
        base_type = self._extract_type(type_name)
        return self.TYPE_SIZES.get(base_type, 8) if base_type != "struct" else None  # Structs need context

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Map variables to their declared types
        var_types = {name: self._extract_type(info.get("type", "")) 
                    for name, info in variables.items()}
        var_sizes = {name: self._get_type_size(info.get("type", "")) 
                    for name, info in variables.items()}

        # Track allocations
        alloc_types = {}
        for call in calls:
            target = call.get("target", "")
            if target in {"malloc", "calloc", "realloc"}:
                addr = call.get("address", "")
                ptr = self._get_assigned_var(disasm, addr)
                args = self._get_call_args(disasm, addr)
                if ptr and args and args[0].isdigit():
                    size = int(args[0]) if target != "calloc" else int(args[0]) * int(args[1] or 1)
                    alloc_types[ptr] = ("unknown", size)  # Unknown type, known size

        # Step 2: Detect casts and dereferences
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()
            
            # Look for pointer dereferences or casts
            if "[" in operand or any(c in instr for c in self.CAST_INDICATORS):
                var_match = re.search(r'(\w+)(?:\[|\s|$)', operand)
                if var_match:
                    var_name = var_match.group(1)
                    orig_type = var_types.get(var_name, "unknown")
                    orig_size = var_sizes.get(var_name) or alloc_types.get(var_name, ("unknown", None))[1]
                    
                    if orig_size and "MOV" in instr:
                        # Check size mismatch in cast
                        dest = operand.split("=")[0].strip() if "=" in operand else operand.split(",")[0].strip()
                        dest_type = var_types.get(dest, "unknown")
                        dest_size = var_sizes.get(dest) or self.TYPE_SIZES.get(dest_type, 8)
                        
                        if orig_type != dest_type and orig_size != dest_size:
                            self._add_potential_finding(func_name, addr, var_name, orig_type, dest_type, "cast")

        # Step 3: Check function argument passing
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.ACCESS_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if len(args) < 2:
                    continue
                
                src = args[1]  # Source buffer typically
                for var_name, orig_type in var_types.items():
                    if var_name in src:
                        expected_size = var_sizes.get(var_name)
                        if expected_size:
                            # Model memory access size
                            access_size = Int(f"{func_name}_{call_addr}_size")
                            if target in {"memcpy", "memmove", "memcmp"} and args[2].isdigit():
                                solver.add(access_size == int(args[2]))
                            else:
                                solver.add(access_size >= 0)  # Tainted or unknown
                            
                            overflow = Bool(f"{func_name}_{call_addr}_overflow")
                            solver.add(overflow == (access_size > expected_size))
                            
                            if src in tainted_params or not self._check_type_consistency(disasm, call_addr, src):
                                self._add_potential_finding(func_name, call_addr, src, orig_type, target, "function arg")

        # Step 4: Check struct mismatches
        for access in mem_accesses:
            operand = access.get("operand", "")
            if "struct" in operand.lower() and ("+" in operand or "[" in operand):
                var_name = re.search(r'(\w+)', operand).group(1)
                if var_name in var_types and var_types[var_name] != "struct":
                    self._add_potential_finding(func_name, access.get("address", ""), var_name, var_types[var_name], "struct", "struct access")

    def _add_potential_finding(self, func_name, addr, var_name, orig_type, new_type, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, var_name, orig_type, new_type, reason))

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

    def _check_type_consistency(self, disasm: list, call_addr: str, var_name: str) -> bool:
        """Check if type usage is consistent before the call."""
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == call_addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if var_name in prev and any(c in prev for c in self.CAST_INDICATORS):
                        return False  # Inconsistent cast detected
        return True

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, var_name, orig_type, new_type, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    message = f"Type confusion: '{var_name}' (type {orig_type}) used as {new_type} ({reason})"
                    severity = "HIGH"  # Potentially exploitable
                    
                    if reason == "function arg":
                        overflow = Bool(f"{func_name}_{addr}_overflow")
                        if overflow in model and model.eval(overflow, model_completion=True):
                            actual_size = model[Int(f"{func_name}_{addr}_size")].as_long()
                            message += f" (access size {actual_size} exceeds expected)"
                            severity = "CRITICAL"  # Memory corruption risk
                    
                    finding_key = (func_name, addr, var_name)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Type Confusion",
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
