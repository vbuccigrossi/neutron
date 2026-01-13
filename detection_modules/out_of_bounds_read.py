# detection_modules/out_of_bounds_read.py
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

class OutOfBoundsReadDetector(DetectionModule):
    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def _extract_buffer_size(self, var_type: str) -> int:
        """Extract buffer size from type (e.g., 'char[32]' -> 32)."""
        match = re.search(r'\[(\d+)\]', var_type)
        return int(match.group(1)) if match else None

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Track buffer sizes and allocations
        buffer_sizes = {}
        for var_name, var_info in variables.items():
            size = self._extract_buffer_size(var_info.get("type", ""))
            if size:
                buffer_sizes[var_name] = size
        
        # Check allocations (malloc, etc.)
        for call in calls:
            target = call.get("target", "")
            if target in {"malloc", "calloc", "realloc"}:
                call_addr = call.get("address", "")
                args = self._get_call_args(disasm, call_addr)
                if args and args[0].isdigit():
                    size = int(args[0])
                    for access in mem_accesses:
                        if access.get("address", "") > call_addr and "=" in access.get("operand", ""):
                            var_name = access.get("operand", "").split("=")[0].strip()
                            buffer_sizes[var_name] = size if target != "calloc" else size * int(args[1] or 1)

        # Step 1: Check memory accesses for out-of-bounds reads
        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            instr = disasm_for_addr(disasm, addr).upper()
            
            # Look for reads (e.g., MOV reg, [buf + n], CMP [buf + n], reg)
            if ("[" in operand and ("MOV" in instr or "CMP" in instr) and 
                not instr.startswith("MOV [")):  # Exclude writes
                for var_name, buf_size in buffer_sizes.items():
                    if var_name in operand:
                        offset = self._extract_offset(operand)
                        if offset is not None:
                            read_offset = Int(f"{func_name}_{addr}_offset_{var_name}")
                            solver.add(read_offset == offset)
                            if offset >= buf_size:
                                self._add_potential_finding(func_name, addr, var_name, buf_size, offset, "fixed offset read")
                            elif var_name in tainted_params:
                                solver.add(read_offset >= buf_size)  # Tainted offset could exceed
                                self._add_potential_finding(func_name, addr, var_name, buf_size, offset, "tainted offset read")

        # Step 2: Check loops for unbounded reads
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for access in mem_accesses:
                    addr = access.get("address", "")
                    if addr > loop_addr:
                        operand = access.get("operand", "")
                        instr = disasm_for_addr(disasm, addr).upper()
                        if "[" in operand and ("MOV" in instr or "CMP" in instr) and not instr.startswith("MOV ["):
                            for var_name, buf_size in buffer_sizes.items():
                                if var_name in operand:
                                    offset = self._extract_offset(operand)
                                    if offset is not None:
                                        read_offset = Int(f"{func_name}_{addr}_offset_{var_name}")
                                        solver.add(read_offset >= buf_size)
                                        self._add_potential_finding(func_name, addr, var_name, buf_size, offset, "loop-based read")

        # Step 3: Check pointer arithmetic reads
        for call in calls:
            target = call.get("target", "")
            if target in {"memcpy", "memmove", "bcopy"}:
                call_addr = call.get("address", "")
                args = self._get_call_args(disasm, call_addr)
                if len(args) >= 3:
                    src = args[1]  # Source buffer
                    size = args[2]  # Size to copy
                    for var_name, buf_size in buffer_sizes.items():
                        if var_name in src and size.isdigit() and int(size) > buf_size:
                            self._add_potential_finding(func_name, call_addr, var_name, buf_size, int(size), "memcpy read")

    def _add_potential_finding(self, func_name, addr, var_name, buf_size, offset, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, var_name, buf_size, offset, reason))

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):
                        try:
                            args.append(prev.split(", ")[1].strip())
                        except IndexError:
                            pass
                    elif "CALL" in prev:
                        break
        return args[::-1]

    def _extract_offset(self, operand: str) -> int:
        """Extract offset from [buf + n] or similar."""
        match = re.search(r'\[.*\+(\d+)\]', operand)
        return int(match.group(1)) if match else 0

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, var_name, buf_size, offset, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    severity = "HIGH"
                    message = f"Out-of-bounds read on buffer '{var_name}' (size {buf_size}) at offset {offset} ({reason})"
                    
                    read_offset = Int(f"{func_name}_{addr}_offset_{var_name}")
                    if read_offset in model and model.eval(read_offset >= buf_size, model_completion=True):
                        severity = "CRITICAL"
                        actual_offset = model[read_offset].as_long()
                        message = f"Out-of-bounds read on buffer '{var_name}' (size {buf_size}) at offset {actual_offset} ({reason})"
                    
                    elif offset >= buf_size:
                        severity = "CRITICAL"

                    finding_key = (func_name, addr, var_name, reason)
                    context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                    if finding_key not in reported:
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Out-of-Bounds Read",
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
