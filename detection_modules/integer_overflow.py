# detection_modules/integer_overflow.py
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

class IntegerOverflowDetector(DetectionModule):
    ARITHMETIC_OPS = {"ADD", "SUB", "MUL", "IMUL"}  # Focus on common overflow-prone ops
    IMPACT_FUNCTIONS = {"malloc", "calloc", "realloc", "memcpy", "memmove", "strcpy", "strncpy"}

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        variables = func.get("variables", {})
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Identify arithmetic operations
        for i, instr in enumerate(disasm):
            instr_str = instr.get("instruction", "").upper()
            addr = instr.get("address", "")
            if any(op in instr_str for op in self.ARITHMETIC_OPS):
                operands = self._extract_operands(instr_str)
                if len(operands) >= 2:
                    # Model operands as 32-bit ints (common case; could extend to 64-bit)
                    op1 = Int(f"{func_name}_{addr}_op1")
                    op2 = Int(f"{func_name}_{addr}_op2")
                    result = Int(f"{func_name}_{addr}_result")
                    
                    # Assume operands could be tainted or max values
                    if any(op in tainted_params for op in operands):
                        solver.add(op1 >= 0)
                        solver.add(op2 >= 0)
                    else:
                        solver.add(op1 <= 0x7FFFFFFF)  # INT_MAX
                        solver.add(op2 <= 0x7FFFFFFF)
                        solver.add(op1 >= -0x80000000)  # INT_MIN
                        solver.add(op2 >= -0x80000000)
                    
                    # Model the operation
                    if "ADD" in instr_str:
                        solver.add(result == op1 + op2)
                    elif "SUB" in instr_str:
                        solver.add(result == op1 - op2)
                    elif "MUL" in instr_str or "IMUL" in instr_str:
                        solver.add(result == op1 * op2)
                    
                    # Check for overflow
                    overflow = Bool(f"{func_name}_{addr}_overflow")
                    solver.add(overflow == (result > 0x7FFFFFFF) | (result < -0x80000000))

                    # Step 2: Check if result impacts a vulnerable call
                    for call in calls:
                        call_addr = call.get("address", "")
                        target = call.get("target", "")
                        if call_addr > addr and target in self.IMPACT_FUNCTIONS:
                            args = self._get_call_args(disasm, call_addr)
                            if args and any(op in args for op in operands):
                                self._add_potential_finding(func_name, addr, call_addr, target, instr_str, "overflow affects allocation/copy")

                    # Step 3: Check array access
                    for j in range(i + 1, min(i + 10, len(disasm))):
                        next_instr = disasm[j].get("instruction", "").upper()
                        next_addr = disasm[j].get("address", "")
                        if "[" in next_instr and ("MOV" in next_instr or "CMP" in next_instr):
                            for var_name in variables:
                                if var_name in next_instr:
                                    self._add_potential_finding(func_name, addr, next_addr, "array access", instr_str, "overflow affects array index")

        # Step 4: Check loops with arithmetic
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for j in range(i + 1, len(disasm)):
                    instr_str = disasm[j].get("instruction", "").upper()
                    addr = disasm[j].get("address", "")
                    if any(op in instr_str for op in self.ARITHMETIC_OPS):
                        operands = self._extract_operands(instr_str)
                        if len(operands) >= 2:
                            op1 = Int(f"{func_name}_{addr}_op1")
                            op2 = Int(f"{func_name}_{addr}_op2")
                            result = Int(f"{func_name}_{addr}_result")
                            solver.add(result == op1 + op2)  # Assume addition for simplicity
                            solver.add(result > 0x7FFFFFFF)
                            self._add_potential_finding(func_name, addr, addr, "loop", instr_str, "overflow in loop")

    def _add_potential_finding(self, func_name, arith_addr, impact_addr, target, operation, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, arith_addr, impact_addr, target, operation, reason))

    def _extract_operands(self, instr: str) -> list:
        """Extract operands from instruction (e.g., 'ADD eax, ebx' -> ['eax', 'ebx'])."""
        parts = re.split(r'[,\s]+', instr)
        return [p for p in parts[1:] if p and not p.startswith('0x') and not p.isdigit()]  # Registers/vars only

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
                for f_name, arith_addr, impact_addr, target, operation, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    overflow = Bool(f"{func_name}_{arith_addr}_overflow")
                    if overflow in model and model.eval(overflow, model_completion=True):
                        message = f"Integer overflow in {operation} impacts {target} ({reason})"
                        severity = "CRITICAL" if target in self.IMPACT_FUNCTIONS else "HIGH"
                        finding_key = (func_name, arith_addr, impact_addr)
                        if finding_key not in reported:
                            context = self._get_context(func, impact_addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Integer Overflow",
                                "message": message,
                                "severity": severity,
                                "address": arith_addr,  # Report the arithmetic op, not the impact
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
