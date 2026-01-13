# detection_modules/arbitrary_memory_read.py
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

class ArbitraryMemoryReadDetector(DetectionModule):
    READ_FUNCTIONS = {
        # Memory copy/transfer
        "memcpy", "memmove", "bcopy", "memccpy",
        # File/network reads
        "read", "fread", "recv", "recvfrom", "recvmsg", "readv",
        # String ops with length
        "strncpy", "strncat", "strndup", "memchr", "memcmp",
        # SSL/TLS-specific (OpenSSL, etc.)
        "SSL_read", "BIO_read", "SSL_peek",
        # Socket utilities
        "getsockopt", "getpeername", "getsockname"
    }
    INPUT_FUNCTIONS = {
        # Standard input
        "read", "fread", "recv", "recvfrom", "recvmsg", "readv",
        "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf",
        "gets", "fgets", "getline", "getdelim",
        # Network/SSL
        "SSL_read", "BIO_read", "SSL_peek", "accept", "recvmsg",
        # Env and args
        "getenv", "getopt", "getopt_long", "argv", "argc",
        # User-controlled sources
        "strtol", "strtoul", "atoi", "atol", "atoll"  # Parsed numbers
    }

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
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Track buffer sizes
        buffer_sizes = {}
        for var_name, var_info in variables.items():
            size = self._extract_buffer_size(var_info.get("type", ""))
            if size:
                buffer_sizes[var_name] = size
        
        # Track dynamic allocations
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in {"malloc", "calloc", "realloc", "alloca"}:
                args = self._get_call_args(disasm, call_addr)
                if args and args[0].isdigit():
                    size = int(args[0]) if target != "calloc" else int(args[0]) * int(args[1] or 1)
                    for access in mem_accesses:
                        if access.get("address", "") > call_addr and "=" in access.get("operand", ""):
                            var_name = access.get("operand", "").split("=")[0].strip()
                            buffer_sizes[var_name] = size

        # Step 1: Check read functions
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.READ_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if len(args) < 3:  # Need dest, src, len
                    continue
                
                dest = args[0]
                src = args[1]
                read_len = args[2]
                
                # Is length tainted?
                is_tainted = (read_len in tainted_params or 
                            any(call.get("target", "") in self.INPUT_FUNCTIONS and 
                                read_len in self._get_call_args(disasm, call.get("address", ""))
                                for call in calls if call.get("address", "") < call_addr))
                
                # Get buffer size
                buf_size = None
                for var_name, size in buffer_sizes.items():
                    if var_name in src or var_name in dest:
                        buf_size = size
                        break
                
                if buf_size and (is_tainted or read_len.isdigit()):
                    len_var = Int(f"{func_name}_{call_addr}_read_len")
                    if is_tainted:
                        solver.add(len_var >= 0)  # Unbounded
                    elif read_len.isdigit():
                        solver.add(len_var == int(read_len))
                    
                    overflow = Bool(f"{func_name}_{call_addr}_overflow")
                    solver.add(overflow == (len_var > buf_size))

                    # Check validation
                    validated = self._check_validation(disasm, call_addr, read_len, buf_size)
                    if not validated:
                        self._add_potential_finding(func_name, call_addr, target, src, buf_size, read_len, "function call")

        # Step 2: Check pointer dereferences
        for access in mem_accesses:
            addr = access.get("address", "")
            operand = access.get("operand", "")
            instr = disasm_for_addr(disasm, addr).upper()
            if "[" in operand and ("MOV" in instr or "CMP" in instr) and not instr.startswith("MOV ["):
                for var_name, buf_size in buffer_sizes.items():
                    if var_name in operand:
                        offset_match = re.search(r'\[.*\+(\w+)\]', operand)
                        if offset_match:
                            offset = offset_match.group(1)
                            is_tainted = (offset in tainted_params or 
                                        any(call.get("target", "") in self.INPUT_FUNCTIONS and 
                                            offset in self._get_call_args(disasm, call.get("address", ""))
                                            for call in calls if call.get("address", "") < addr))
                            if is_tainted:
                                len_var = Int(f"{func_name}_{addr}_offset")
                                solver.add(len_var >= 0)
                                overflow = Bool(f"{func_name}_{addr}_overflow")
                                solver.add(overflow == (len_var > buf_size))
                                validated = self._check_validation(disasm, addr, offset, buf_size)
                                if not validated:
                                    self._add_potential_finding(func_name, addr, "pointer dereference", var_name, buf_size, offset, "pointer access")

        # Step 3: Check loop-based reads
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for j in range(i + 1, len(disasm)):
                    call = next((c for c in calls if c.get("address", "") == disasm[j].get("address", "")), None)
                    if call and call.get("target", "") in self.READ_FUNCTIONS:
                        args = self._get_call_args(disasm, call.get("address", ""))
                        if len(args) < 3:
                            continue
                        dest, src, read_len = args[0], args[1], args[2]
                        buf_size = next((size for var_name, size in buffer_sizes.items() if var_name in src or var_name in dest), None)
                        if buf_size and read_len in tainted_params:
                            len_var = Int(f"{func_name}_{call.get('address', '')}_read_len")
                            solver.add(len_var >= 0)
                            overflow = Bool(f"{func_name}_{call.get('address', '')}_overflow")
                            solver.add(overflow == (len_var > buf_size))
                            validated = self._check_validation(disasm, call.get("address", ""), read_len, buf_size)
                            if not validated:
                                self._add_potential_finding(func_name, call.get("address", ""), call.get("target", ""), src, buf_size, read_len, "loop-based read")
                    break

    def _check_validation(self, disasm: list, addr: str, length_var: str, buf_size: int) -> bool:
        """Check for bounds validation before the read."""
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == addr:
                for j in range(max(0, i - 20), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if length_var in prev and ("CMP" in prev or "TEST" in prev):
                        # Check if compared to buffer size or a constant <= buf_size
                        parts = prev.split(",")
                        if len(parts) > 1:
                            limit = parts[1].strip()
                            if limit.isdigit() and int(limit) <= buf_size:
                                next_instr = disasm[j + 1].get("instruction", "").upper()
                                if "J" in next_instr:  # Conditional jump after comparison
                                    return True
        return False

    def _add_potential_finding(self, func_name, addr, target, buffer, buf_size, read_len, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, target, buffer, buf_size, read_len, reason))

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
                for f_name, addr, target, buffer, buf_size, read_len, reason in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    overflow = Bool(f"{func_name}_{addr}_overflow")
                    message = f"Arbitrary memory read in {target}: buffer '{buffer}' (size {buf_size}) read with unvalidated length '{read_len}' ({reason})"
                    severity = "CRITICAL"
                    
                    if overflow in model and model.eval(overflow, model_completion=True):
                        actual_len = model[Int(f"{func_name}_{addr}_{'read_len' if 'read_len' in str(overflow) else 'offset'}")].as_long()
                        message += f" (possible read of {actual_len} bytes)"
                    
                    finding_key = (func_name, addr, buffer, reason)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Arbitrary Memory Read",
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
