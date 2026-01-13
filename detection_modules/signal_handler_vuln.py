# detection_modules/signal_handler_vuln.py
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

class SignalHandlerVulnDetector(DetectionModule):
    SIGNAL_FUNCS = {"signal", "sigaction"}  # Registration funcs
    UNSAFE_FUNCS = {
        "printf", "fprintf", "sprintf", "snprintf", "malloc", "free", "calloc", "realloc",  # Heap/IO
        "exit", "abort", "system", "popen", "exec", "write", "read"  # Non-async-safe
    }
    SHARED_OPS = {"open", "close", "read", "write", "unlink"}  # Race-prone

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

        # Step 1: Identify signal handlers
        handlers = {}
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.SIGNAL_FUNCS:
                args = self._get_call_args(disasm, addr)
                if len(args) > 1:  # signal(sig, handler) or sigaction(sig, act, oldact)
                    handler = args[1]  # Handler func name or addr
                    if handler.startswith("0x") or handler.isdigit():
                        handlers[handler] = addr
                    else:
                        handlers[f"FUN_{handler}"] = addr

        # Step 2: Analyze handler functions
        for handler, reg_addr in handlers.items():
            handler_calls = [c for c in calls if c.get("address", "") > reg_addr]
            for call in handler_calls:
                target = call.get("target", "")
                call_addr = call.get("address", "")
                if func_name == handler or call_addr > reg_addr:
                    # Unsafe function check
                    if target in self.UNSAFE_FUNCS:
                        solver.add(Bool(f"{func_name}_{call_addr}_unsafe") == True)
                        self._add_potential_finding(func_name, call_addr, target, "unsafe-call", False)

                    # Shared resource check
                    if target in self.SHARED_OPS:
                        solver.add(Bool(f"{func_name}_{call_addr}_race") == True)
                        self._add_potential_finding(func_name, call_addr, target, "race-condition", True)

        # Step 3: Check nested calls in handlers
        for call in calls:
            target = call.get("target", "")
            if target in handlers:
                nested_calls = [c for c in calls if c.get("address", "") > call.get("address", "")]
                for nc in nested_calls:
                    if nc.get("target", "") in self.UNSAFE_FUNCS:
                        self._add_potential_finding(func_name, nc.get("address", ""), nc.get("target", ""), "unsafe-nested-call", False)

    def _add_potential_finding(self, func_name, addr, func, vuln_type, is_race):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, func, vuln_type, is_race))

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
                for f_name, addr, func, vuln_type, is_race in self._potential_findings:
                    if f_name != func_name:
                        continue
                    
                    unsafe = Bool(f"{func_name}_{addr}_unsafe")
                    race = Bool(f"{func_name}_{addr}_race")
                    message = f"Signal handler vulnerability: '{func}' in {vuln_type}"
                    severity = "MEDIUM"
                    
                    if unsafe in model and model.eval(unsafe, model_completion=True):
                        severity = "CRITICAL" if func in {"malloc", "free", "system"} else "HIGH"
                    elif race in model and model.eval(race, model_completion=True):
                        message += " (potential race condition)"
                        severity = "HIGH"
                    
                    finding_key = (func_name, addr, func)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Signal Handler Issue",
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
