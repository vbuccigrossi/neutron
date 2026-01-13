# detection_modules/insecure_syscall.py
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

class InsecureSyscallDetector(DetectionModule):
    RISKY_SYSCALLS = {
        # File/network ops
        "ioctl", "getsockopt", "setsockopt", "recvmsg", "sendmsg",
        # Process control
        "ptrace", "fork", "vfork", "clone",
        # Memory/sys ops
        "mmap", "mremap", "mprotect", "munmap",
        # Deprecated/dangerous
        "sysenter", "int 0x80", "syscall"  # Direct syscall invocations
    }
    INPUT_SOURCES = {
        "read", "fread", "recv", "recvfrom", "recvmsg", "scanf", "fscanf", "sscanf",
        "getenv", "getopt", "argv", "argc", "SSL_read", "BIO_read"
    }
    SAFE_WRAPPERS = {"openat", "fstatat", "readlinkat"}  # Modern alternatives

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
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Identify input sources
        tainted_vars = set(tainted_params)
        for call in calls:
            if call.get("target", "") in self.INPUT_SOURCES:
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                dest = self._get_assigned_var(disasm, addr)
                if dest:
                    tainted_vars.add(dest)

        # Step 2: Track taint propagation
        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest = dest.strip()
                src = src.strip()
                if any(t in src for t in tainted_vars):
                    tainted_vars.add(dest)

        # Step 3: Detect risky syscalls
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.RISKY_SYSCALLS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue
                
                # Check for tainted args
                is_tainted = any(arg in tainted_vars for arg in args)
                
                # Check error handling
                checked = self._check_error_handling(disasm, call_addr)
                
                # Model syscall return
                ret_val = Int(f"{func_name}_{call_addr}_ret")
                solver.add(ret_val <= 0)  # Possible failure
                
                # Flag issues
                if is_tainted or not checked:
                    self._add_potential_finding(func_name, call_addr, target, args, is_tainted, not checked)

        # Step 4: Check direct syscall invocations (inline asm)
        for instr in disasm:
            instr_text = instr.get("instruction", "").upper()
            addr = instr.get("address", "")
            if "SYSCALL" in instr_text or "INT 0x80" in instr_text or "SYSENTER" in instr_text:
                # Look back for args in registers
                args = self._get_inline_args(disasm, addr)
                is_tainted = any(arg in tainted_vars for arg in args)
                checked = self._check_error_handling(disasm, addr)
                if is_tainted or not checked:
                    syscall_num = self._get_syscall_number(disasm, addr)
                    self._add_potential_finding(func_name, addr, f"direct_syscall_{syscall_num}", args, is_tainted, not checked)

    def _add_potential_finding(self, func_name, addr, syscall, args, is_tainted, no_error_check):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, syscall, args, is_tainted, no_error_check))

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

    def _get_inline_args(self, disasm: list, syscall_addr: str) -> list:
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == syscall_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if "MOV" in prev and any(reg in prev for reg in ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI"]):
                        try:
                            args.append(prev.split(", ")[1].strip())
                        except IndexError:
                            pass
                break
        return args

    def _get_syscall_number(self, disasm: list, syscall_addr: str) -> str:
        for i, instr in enumerate(disasm):
            if instr.get("address") == syscall_addr:
                for j in range(max(0, i - 5), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if "MOV" in prev and "RAX" in prev:  # Syscall number in RAX
                        return prev.split(", ")[1].strip()
        return "unknown"

    def _check_error_handling(self, disasm: list, call_addr: str) -> bool:
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == call_addr:
                for j in range(i, min(i + 10, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "CMP" in next_instr and "RAX" in next_instr:
                        next_jump = disasm[j + 1].get("instruction", "").upper()
                        if "J" in next_jump:  # Conditional jump after return check
                            return True
        return False

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, syscall, args, is_tainted, no_error_check in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    ret_val = Int(f"{func_name}_{addr}_ret")
                    message = f"Insecure syscall usage: {syscall}"
                    severity = "MEDIUM"
                    
                    if is_tainted:
                        message += " (tainted arguments)"
                        severity = "HIGH"
                    if no_error_check:
                        message += " (no error handling)"
                        severity = "HIGH" if not is_tainted else "CRITICAL"
                    if is_tainted and no_error_check and model.eval(ret_val <= 0, model_completion=True):
                        message += " (possible failure with tainted input)"
                        severity = "CRITICAL"
                    
                    finding_key = (func_name, addr, syscall)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Insecure Syscall",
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
