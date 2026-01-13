# detection_modules/uninitialized_memory.py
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

class UninitializedMemoryDetector(DetectionModule):
    INIT_FUNCTIONS = {"memset", "calloc", "bzero"}  # Explicit initializers
    READ_OPS = {"MOV", "CMP", "TEST", "LEA"}  # Ops that read memory
    SENSITIVE_FUNCTIONS = {"RAND_bytes", "EVP_EncryptInit", "SSL_new", "BIO_new"}  # Crypto-related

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

        # Step 1: Identify variables and their init state
        uninit_vars = {}
        for var_name, var_info in variables.items():
            if "init" not in var_info.get("attributes", []) and "*" not in var_info.get("type", ""):  # Non-pointers only for now
                uninit_vars[var_name] = False  # False = uninitialized

        # Track heap allocations (not initialized unless calloc/memset)
        heap_vars = {}
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in {"malloc", "realloc"}:
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    heap_vars[ptr] = False  # Uninitialized unless set
            elif target == "calloc":
                ptr = self._get_assigned_var(disasm, addr)
                if ptr:
                    heap_vars[ptr] = True  # Zeroed out

        # Step 2: Track initialization
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.INIT_FUNCTIONS:
                args = self._get_call_args(disasm, addr)
                if args and args[0] in heap_vars:
                    heap_vars[args[0]] = True
                elif args and args[0] in uninit_vars:
                    uninit_vars[args[0]] = True

        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                dest = operand.split("=")[0].strip()
                if dest in uninit_vars:
                    uninit_vars[dest] = True
                if dest in heap_vars:
                    heap_vars[dest] = True

        # Step 3: Detect uninitialized reads
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()
            
            if any(op in instr for op in self.READ_OPS) and "[" not in operand:  # Exclude pointer derefs for now
                var_match = re.search(r'(\w+)', operand)
                if var_match:
                    var = var_match.group(1)
                    if var in uninit_vars and not uninit_vars[var]:
                        is_sensitive = any(c.get("target", "") in self.SENSITIVE_FUNCTIONS 
                                         and c.get("address", "") < addr for c in calls)
                        self._add_potential_finding(func_name, addr, var, "stack", is_sensitive)
                    elif var in heap_vars and not heap_vars[var]:
                        is_sensitive = any(c.get("target", "") in self.SENSITIVE_FUNCTIONS 
                                         and c.get("address", "") < addr for c in calls)
                        self._add_potential_finding(func_name, addr, var, "heap", is_sensitive)

        # Step 4: Check uninitialized args in calls
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            args = self._get_call_args(disasm, call_addr)
            for arg in args:
                if arg in uninit_vars and not uninit_vars[arg]:
                    is_sensitive = target in self.SENSITIVE_FUNCTIONS
                    self._add_potential_finding(func_name, call_addr, arg, "stack", is_sensitive)
                elif arg in heap_vars and not heap_vars[arg]:
                    is_sensitive = target in self.SENSITIVE_FUNCTIONS
                    self._add_potential_finding(func_name, call_addr, arg, "heap", is_sensitive)

        # Step 5: Check loops for repeated uninit use
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for access in mem_accesses:
                    addr = access.get("address", "")
                    if addr > loop_addr and any(op in disasm_for_addr(disasm, addr).upper() for op in self.READ_OPS):
                        var_match = re.search(r'(\w+)', access.get("operand", ""))
                        if var_match:
                            var = var_match.group(1)
                            if var in uninit_vars and not uninit_vars[var]:
                                self._add_potential_finding(func_name, addr, var, "stack", False)
                            elif var in heap_vars and not heap_vars[var]:
                                self._add_potential_finding(func_name, addr, var, "heap", False)

    def _add_potential_finding(self, func_name, addr, var, mem_type, is_sensitive):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, var, mem_type, is_sensitive))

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
            if hasattr(self, "_potential_findings"):
                for f_name, addr, var, mem_type, is_sensitive in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    message = f"Uninitialized {mem_type} memory: '{var}' used before initialization"
                    severity = "HIGH" if is_sensitive else "MEDIUM"
                    
                    if is_sensitive:
                        message += " (potentially sensitive data exposure)"
                        severity = "CRITICAL"
                    
                    finding_key = (func_name, addr, var)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Uninitialized Memory",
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
