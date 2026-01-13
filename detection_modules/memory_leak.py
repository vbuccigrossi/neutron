# detection_modules/memory_leak.py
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

class MemoryLeakDetector(DetectionModule):
    ALLOC_FUNCTIONS = {
        "malloc", "calloc", "realloc", "strdup", "strndup",  # Standard
        "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc"  # OpenSSL-specific
    }
    FREE_FUNCTIONS = {
        "free", "OPENSSL_free", "CRYPTO_free"  # Standard + OpenSSL
    }
    SENSITIVE_FUNCTIONS = {
        "RAND_bytes", "EVP_EncryptInit", "SSL_new", "BIO_new", "EVP_PKEY_new"
    }

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.6)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        called_funcs = func.get("calledFunctions", [])  # For indirect frees

        # Track allocations
        allocs = {}  # ptr -> (alloc_addr, size, is_sensitive, loop_count)
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.ALLOC_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                ptr = self._get_assigned_var(disasm, call_addr)
                size = int(args[0]) if args and args[0].isdigit() else None
                is_sensitive = any(c.get("target", "") in self.SENSITIVE_FUNCTIONS 
                                 and c.get("address", "") < call_addr for c in calls)
                loop_count = self._get_loop_count(disasm, call_addr)
                if ptr:
                    allocs[ptr] = (call_addr, size, is_sensitive or ptr in tainted_params, loop_count)

        # Track frees and overwrites
        frees = set()
        overwrites = set()
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.FREE_FUNCTIONS:
                args = self._get_call_args(disasm, addr)
                if args:
                    frees.add(args[0])
            # Check called functions for indirect frees
            elif target in called_funcs and any(f in called_funcs[target] for f in self.FREE_FUNCTIONS):
                args = self._get_call_args(disasm, addr)
                if args:
                    frees.update(args)

        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            if "=" in operand and any(ptr in operand.split("=")[0] for ptr in allocs):
                overwrites.add(operand.split("=")[0].strip())

        # Step 1: Check for unfreed allocations
        for ptr, (alloc_addr, size, is_sensitive, loop_count) in allocs.items():
            if ptr not in frees and ptr not in overwrites:
                ptr_reachable = Bool(f"{func_name}_{alloc_addr}_reachable")
                solver.add(ptr_reachable == True)
                
                returned = self._is_returned(disasm, ptr)
                stored = self._is_stored_globally(mem_accesses, ptr)
                escaped = self._is_escaped(func, ptr, calls)
                if not (returned or stored or escaped):
                    leak_size = Int(f"{func_name}_{alloc_addr}_leak_size")
                    solver.add(leak_size == (size * loop_count if size and loop_count > 1 else size or 0))
                    self._add_potential_finding(func_name, alloc_addr, ptr, leak_size, is_sensitive)

        # Step 2: Check loops for repeated allocations
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for call in calls:
                    call_addr = call.get("address", "")
                    if call_addr > loop_addr and call.get("target", "") in self.ALLOC_FUNCTIONS:
                        ptr = self._get_assigned_var(disasm, call_addr)
                        if ptr and ptr not in frees:
                            args = self._get_call_args(disasm, call_addr)
                            size = int(args[0] or 0) if args else 0
                            loop_count = self._get_loop_count(disasm, call_addr)
                            leak_size = Int(f"{func_name}_{call_addr}_leak_size")
                            solver.add(leak_size == (size * loop_count))
                            self._add_potential_finding(func_name, call_addr, ptr, leak_size, ptr in tainted_params)

        # Step 3: Check error paths (with bounds fix)
        for i, instr in enumerate(disasm):
            if ("J" in instr.get("instruction", "").upper() and 
                i + 1 < len(disasm) and  # Bounds check
                "RET" in disasm[i + 1].get("instruction", "").upper()):
                exit_addr = instr.get("address", "")
                for ptr, (alloc_addr, size, is_sensitive, loop_count) in allocs.items():
                    if alloc_addr < exit_addr and ptr not in frees:
                        leak_size = Int(f"{func_name}_{alloc_addr}_leak_size")
                        solver.add(leak_size == (size * loop_count if size and loop_count > 1 else size or 0))
                        self._add_potential_finding(func_name, alloc_addr, ptr, leak_size, is_sensitive)

    def _add_potential_finding(self, func_name, addr, ptr, size, is_sensitive):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, ptr, size, is_sensitive))

    def _get_assigned_var(self, disasm: list, call_addr: str) -> str:
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(i, min(i + 5, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "MOV" in next_instr:
                        if "=" in next_instr:
                            return next_instr.split("=")[0].strip()
                        elif "," in next_instr:
                            return next_instr.split(",")[0].strip()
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

    def _is_returned(self, disasm: list, ptr: str) -> bool:
        for i, instr in enumerate(disasm[-5:], start=len(disasm)-5):
            if "RET" in instr.get("instruction", "").upper() and i > 0:
                prev = disasm[i - 1].get("instruction", "").upper()
                return ptr in prev and "MOV" in prev and "RAX" in prev
        return False

    def _is_stored_globally(self, mem_accesses: list, ptr: str) -> bool:
        for access in mem_accesses:
            operand = access.get("operand", "")
            if ptr in operand and "GLOBAL" in operand.upper():
                return True
        return False

    def _is_escaped(self, func: dict, ptr: str, calls: list) -> bool:
        """Check if pointer escapes via parameters or struct fields."""
        for call in calls:
            args = self._get_call_args(func.get("disassembly", []), call.get("address", ""))
            if ptr in args:
                return True
        # Check struct field assignments (simplified)
        for access in func.get("memory_accesses", []):
            operand = access.get("operand", "")
            if ptr in operand and "->" in operand:
                return True
        return False

    def _get_loop_count(self, disasm: list, call_addr: str) -> int:
        """Estimate loop iterations (simplified heuristic)."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 20), i):
                    prev = instr.get("instruction", "").upper()
                    if "LOOP" in prev or ("J" in prev and "CMP" in disasm[j-1].get("instruction", "").upper()):
                        # Look for loop bound (e.g., CMP reg, 10)
                        if "CMP" in disasm[j-1].get("instruction", "").upper():
                            try:
                                bound = int(disasm[j-1].get("instruction", "").split(",")[1].strip())
                                return bound
                            except (IndexError, ValueError):
                                return 1
                        return 1  # Default single iteration
        return 1

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, ptr, size, is_sensitive in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    reachable = Bool(f"{func_name}_{addr}_reachable")
                    leak_size = model[Int(f"{func_name}_{addr}_leak_size")] if size in model else size
                    if reachable in model and model.eval(reachable, model_completion=True):
                        size_val = leak_size.as_long() if leak_size and hasattr(leak_size, "as_long") else size or "unknown"
                        message = f"Memory leak: {ptr} allocated (size {size_val}) not freed"
                        severity = "HIGH" if is_sensitive else "MEDIUM"
                        if is_sensitive:
                            message += " (potentially sensitive data)"
                            severity = "CRITICAL" if size_val and (isinstance(size_val, int) and size_val > 64) else "HIGH"
                        finding_key = (func_name, addr, ptr)
                        if finding_key not in reported:
                            context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                            findings.append({
                                "function": func_name,
                                "vulnerability": "Memory Leak",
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
