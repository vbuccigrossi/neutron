# detection_modules/race_condition.py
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
logging.basicConfig(level=logging.ERROR)
logger = logging.getLogger(__name__)

class RaceConditionDetector(DetectionModule):
    THREAD_FUNCTIONS = {
        "pthread_create", "pthread_join", "fork", "clone",  # POSIX threads/processes
        "CreateThread", "_beginthread"  # Windows threads
    }
    SYNC_FUNCTIONS = {
        "pthread_mutex_lock", "pthread_mutex_unlock", "sem_wait", "sem_post",
        "EnterCriticalSection", "LeaveCriticalSection", "lockf", "flock"
    }
    SHARED_ACCESS_OPS = {"MOV", "CMP", "ADD", "SUB"}  # Ops that read/write memory

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.7)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        variables = func.get("variables", {})
        mem_accesses = func.get("memory_accesses", [])

        # Step 1: Detect multi-threading
        is_threaded = False
        for call in calls:
            if call.get("target", "") in self.THREAD_FUNCTIONS:
                is_threaded = True
                break
        if not is_threaded:
            logger.debug(f"{func_name} not multi-threaded; skipping race condition check")
            return

        # Step 2: Identify shared resources (globals, statics)
        shared_resources = {name for name, info in variables.items() 
                          if info.get("scope", "").lower() in {"global", "static"}}

        # Step 3: Check for synchronization
        sync_points = set()
        for call in calls:
            if call.get("target", "") in self.SYNC_FUNCTIONS:
                sync_points.add(call.get("address", ""))

        # Step 4: Find unsynchronized accesses to shared resources
        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            instr = disasm_for_addr(disasm, addr).upper()
            
            # Look for read/write to shared resources
            for res in shared_resources:
                if res in operand and any(op in instr for op in self.SHARED_ACCESS_OPS):
                    # Check if access is synchronized
                    is_synced = False
                    for sync_addr in sync_points:
                        if addr > sync_addr:  # Rough check: after a lock
                            # Look for unlock before access (simplified)
                            for call in calls:
                                if (call.get("address", "") > sync_addr and 
                                    call.get("address", "") < addr and 
                                    call.get("target", "") in self.SYNC_FUNCTIONS and 
                                    "unlock" in call.get("target", "").lower()):
                                    is_synced = False
                                    break
                            else:
                                is_synced = True
                                break
                    
                    if not is_synced:
                        access_type = "write" if "MOV" in instr and operand.startswith(res) else "read"
                        self._add_potential_finding(func_name, addr, res, access_type)

        # Step 5: Check file operations (e.g., global file descriptors)
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in {"open", "fopen", "write", "read", "close"}:
                args = self._get_call_args(disasm, call_addr)
                if not any(sync_addr < call_addr for sync_addr in sync_points):
                    self._add_potential_finding(func_name, call_addr, target, "file operation")

    def _add_potential_finding(self, func_name, addr, resource, access_type):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, resource, access_type))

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

        if hasattr(self, "_potential_findings"):
            for f_name, addr, resource, access_type in self._potential_findings:
                if f_name != func_name:
                    continue
                
                message = f"Potential race condition on {access_type} of shared resource '{resource}'"
                severity = "HIGH" if "write" in access_type else "MEDIUM"
                finding_key = (func_name, addr, resource)
                if finding_key not in reported:
                    context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                    findings.append({
                        "function": func_name,
                        "vulnerability": "Race Condition",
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
