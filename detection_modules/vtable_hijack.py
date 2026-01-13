# detection_modules/vtable_hijack.py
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

class VTableHijackDetector(DetectionModule):
    VCALL_OPS = {"CALL", "JMP"}  # Indirect calls/jumps for virtual functions
    WRITE_OPS = {"MOV", "STORE"}  # Ops that might overwrite vptr
    ALLOC_FUNCTIONS = {"malloc", "calloc", "realloc", "new"}  # Object allocators
    FREE_FUNCTIONS = {"free", "delete"}  # Deallocators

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
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})

        # Step 1: Identify potential objects with vptrs
        objects = {}
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.ALLOC_FUNCTIONS:
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    objects[ptr] = {"alloc_addr": addr, "freed": False, "vptr_addr": None}

        for var_name, var_info in variables.items():
            if "class" in var_info.get("type", "").lower() or "*" in var_info.get("type", ""):
                objects[var_name] = {"alloc_addr": None, "freed": False, "vptr_addr": None}

        # Track frees for UAF
        for call in calls:
            if call.get("target", "") in self.FREE_FUNCTIONS:
                args = self._get_call_args(disasm, call.get("address", ""))
                if args and args[0] in objects:
                    objects[args[0]]["freed"] = True

        # Step 2: Find vptr writes and virtual calls
        vptr_writes = {}
        vcalls = {}
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()

            # Detect vptr write (first word of object)
            if any(op in instr for op in self.WRITE_OPS) and "[" in operand:
                var_match = re.search(r'(\w+)\[', operand)
                if var_match:
                    ptr = var_match.group(1)
                    if ptr in objects and "0" in operand:  # Offset 0 = vptr
                        vptr_writes[addr] = ptr
                        objects[ptr]["vptr_addr"] = addr
                        is_tainted = any(t in operand for t in tainted_params)
                        solver.add(Bool(f"{func_name}_{addr}_vptr_corrupted") == is_tainted)

            # Detect virtual call
            if any(op in instr for op in self.VCALL_OPS) and "[" in operand:
                var_match = re.search(r'(\w+)\[', operand)
                if var_match:
                    ptr = var_match.group(1)
                    if ptr in objects:
                        vcalls[addr] = ptr
                        solver.add(Bool(f"{func_name}_{addr}_vcall") == True)

        # Step 3: Check for corruption paths
        for vcall_addr, ptr in vcalls.items():
            obj = objects[ptr]
            alloc_addr = obj["alloc_addr"]
            freed = obj["freed"]
            vptr_addr = obj["vptr_addr"]

            # Check for UAF
            if freed and any(call.get("address", "") > vptr_addr for call in calls if call.get("target", "") in self.FREE_FUNCTIONS):
                self._add_potential_finding(func_name, vcall_addr, ptr, "use-after-free", tainted_params)

            # Check for vptr corruption
            for write_addr, write_ptr in vptr_writes.items():
                if write_ptr == ptr and write_addr < vcall_addr:
                    is_tainted = any(t in disasm_for_addr(disasm, write_addr) for t in tainted_params)
                    if not self._has_bounds_check(disasm, write_addr, ptr):
                        self._add_potential_finding(func_name, vcall_addr, ptr, "vptr-overwrite", tainted_params if is_tainted else set())

        # Step 4: Check loops with virtual calls
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for vcall_addr, ptr in vcalls.items():
                    if vcall_addr > loop_addr and objects[ptr]["vptr_addr"]:
                        if not self._has_bounds_check(disasm, objects[ptr]["vptr_addr"], ptr):
                            self._add_potential_finding(func_name, vcall_addr, ptr, "loop-corruption", tainted_params)

    def _add_potential_finding(self, func_name, addr, ptr, vuln_type, tainted_params):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr, vuln_type, bool(tainted_params)))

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

    def _has_bounds_check(self, disasm: list, write_addr: str, ptr: str) -> bool:
        """Check for bounds checking before write."""
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == write_addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if ptr in prev and ("CMP" in prev or "TEST" in prev):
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
                for f_name, addr, ptr, vuln_type, is_tainted in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    vcall = Bool(f"{func_name}_{addr}_vcall")
                    corrupted = Bool(f"{func_name}_{addr}_vptr_corrupted")
                    message = f"VTable hijack risk: virtual call on '{ptr}' via {vuln_type}"
                    severity = "HIGH" if is_tainted else "MEDIUM"
                    
                    if (vcall in model and model.eval(vcall, model_completion=True) and 
                        (corrupted not in model or model.eval(corrupted, model_completion=True))):
                        if is_tainted:
                            message += " (tainted input increases exploitability)"
                            severity = "CRITICAL"
                        
                        finding_key = (func_name, addr, ptr)
                        if finding_key not in reported:
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "VTable Hijack",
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
