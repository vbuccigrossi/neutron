# detection_modules/toctou.py
from .base_module import DetectionModule
from z3 import Solver, Bool, sat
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

class TOCTOUDetector(DetectionModule):
    CHECK_FUNCTIONS = {
        "stat", "lstat", "fstat", "access", "faccessat",  # File checks
        "getuid", "geteuid", "getgid", "getegid",        # Permission checks
        "statfs", "fstatfs"                              # Filesystem checks
    }
    USE_FUNCTIONS = {
        "open", "fopen", "read", "write", "fread", "fwrite",  # File ops
        "unlink", "rename", "chmod", "chown", "truncate",     # File mods
        "mkdir", "rmdir"                                      # Dir ops
    }
    SYNC_FUNCTIONS = {
        "flock", "lockf", "fcntl",                        # File locks
        "pthread_mutex_lock", "pthread_mutex_unlock",     # Thread locks
        "sem_wait", "sem_post", "EnterCriticalSection"    # Semaphores
    }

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

        # Step 1: Identify check calls
        checks = {}
        for call in calls:
            target = call.get("target", "")
            if target in self.CHECK_FUNCTIONS:
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                if args:
                    checks[addr] = (target, args[0])  # Typically the filename

        # Step 2: Find use calls
        for check_addr, (check_func, check_arg) in checks.items():
            for call in calls:
                use_addr = call.get("address", "")
                target = call.get("target", "")
                if (target in self.USE_FUNCTIONS and use_addr > check_addr):
                    args = self._get_call_args(disasm, use_addr)
                    if args and check_arg in args:  # Same resource
                        # Step 3: Check for synchronization
                        synced = False
                        for sync_call in calls:
                            sync_addr = sync_call.get("address", "")
                            sync_target = sync_call.get("target", "")
                            if (sync_target in self.SYNC_FUNCTIONS and 
                                check_addr < sync_addr < use_addr):
                                # Check if lock is released before use
                                for unlock in calls:
                                    if (unlock.get("address", "") > sync_addr and 
                                        unlock.get("address", "") < use_addr and 
                                        "unlock" in unlock.get("target", "").lower()):
                                        synced = False
                                        break
                                else:
                                    synced = True
                                    break
                        
                        # Step 4: Flag unsynchronized pairs
                        if not synced:
                            is_tainted = check_arg in tainted_params
                            race_possible = Bool(f"{func_name}_{check_addr}_{use_addr}_race")
                            solver.add(race_possible == True)  # Assume race unless disproven
                            
                            self._add_potential_finding(func_name, check_addr, use_addr, 
                                                      check_func, target, check_arg, is_tainted)

        # Step 5: Check loops with check-use pairs
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):
                loop_addr = instr.get("address", "")
                for check_addr, (check_func, check_arg) in checks.items():
                    if check_addr > loop_addr:
                        for call in calls:
                            use_addr = call.get("address", "")
                            if (call.get("target", "") in self.USE_FUNCTIONS and 
                                use_addr > check_addr and check_arg in self._get_call_args(disasm, use_addr)):
                                if not any(sync.get("address", "") > check_addr and 
                                          sync.get("address", "") < use_addr and 
                                          sync.get("target", "") in self.SYNC_FUNCTIONS 
                                          for sync in calls):
                                    self._add_potential_finding(func_name, check_addr, use_addr, 
                                                              check_func, call.get("target", ""), 
                                                              check_arg, check_arg in tainted_params)

    def _add_potential_finding(self, func_name, check_addr, use_addr, check_func, use_func, resource, is_tainted):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, check_addr, use_addr, check_func, use_func, resource, is_tainted))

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
                for (f_name, check_addr, use_addr, check_func, use_func, resource, is_tainted) in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    race_possible = Bool(f"{func_name}_{check_addr}_{use_addr}_race")
                    message = f"TOCTOU vulnerability: {check_func} checks '{resource}' before {use_func} uses it without synchronization"
                    severity = "HIGH" if is_tainted else "MEDIUM"
                    
                    if race_possible in model and model.eval(race_possible, model_completion=True):
                        if is_tainted:
                            message += " (tainted input increases exploitability)"
                            severity = "CRITICAL"
                    
                    finding_key = (func_name, check_addr, use_addr)
                    if finding_key not in reported:
                        context = self._get_context(func, use_addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "TOCTOU",
                            "message": message,
                            "severity": severity,
                            "address": check_addr,  # Report check as vuln origin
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
