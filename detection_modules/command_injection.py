# detection_modules/command_injection.py
from .base_module import DetectionModule
from z3 import Solver, String, Bool, sat
import re
import logging
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer,
    PatternMatcher
)

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class CommandInjectionDetector(DetectionModule):
    EXEC_SINKS = {
        "system", "exec", "execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe",
        "popen", "wordexp", "call_usermodehelper",  # POSIX/Linux
        "ShellExecute", "CreateProcess", "WinExec"   # Windows
    }
    INPUT_SOURCES = {
        "argv", "argc", "getenv", "getopt", "getopt_long",  # CLI/env
        "read", "fread", "recv", "recvfrom", "recvmsg", "readv",  # File/network
        "scanf", "fscanf", "sscanf", "gets", "fgets", "getline",  # User input
        "SSL_read", "BIO_read", "accept"  # SSL/network
    }
    SANITIZATION_FUNCTIONS = {
        "realpath", "basename", "dirname",  # Path sanitization
        "strchr", "strrchr", "strtok",      # String splitting
        "isalnum", "isdigit", "isalpha",    # Whitelisting
        "escapeshellcmd", "escapeshellarg", # Shell-specific
        "strlen", "strncmp", "strncasecmp"  # Length/bounds checks
    }
    STRING_BUILDERS = {"sprintf", "snprintf", "strcat", "strncat", "strcpy", "strncpy"}

    # Safe command patterns (known benign)
    SAFE_COMMAND_PATTERNS = [
        r'^(ls|pwd|date|whoami|id)$',  # Simple read-only commands
        r'^/usr/bin/[a-zA-Z0-9_-]+$',  # Absolute paths without args
        r'^echo\s+["\'][^;|&`$]*["\']$',  # Echo with quoted literals
    ]

    def __init__(self):
        """Initialize command injection detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=20)
        self.pattern_matcher = PatternMatcher()

        # Add safe patterns to pattern matcher
        for pattern in self.SAFE_COMMAND_PATTERNS:
            self.pattern_matcher.add_negative_pattern(pattern, "Known safe command")

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})

        # Step 1: Identify input sources
        sources = {}
        for call in calls:
            target = call.get("target", "")
            if target in self.INPUT_SOURCES:
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                dest = self._get_assigned_var(disasm, addr)
                if dest and args:  # Ensure args exist
                    sources[dest] = (addr, target, dest in tainted_params or True)

        # Step 2: Enhanced taint propagation
        tainted_vars = set(sources.keys())
        for access in mem_accesses:
            operand = access.get("operand", "")
            addr = access.get("address", "")
            if "=" in operand:
                dest, src = operand.split("=", 1)
                dest = dest.strip()
                src = src.strip()
                if any(t in src for t in tainted_vars) or "[" in src:  # Include pointer derefs
                    tainted_vars.add(dest)

        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            args = self._get_call_args(disasm, addr)
            if not args:
                continue
            if target in self.STRING_BUILDERS:
                if len(args) < 2:
                    continue
                dest = args[0]
                src = args[1:]
                if any(t in src for t in tainted_vars):
                    tainted_vars.add(dest)

        # Step 3: Check execution sinks
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")
            if target in self.EXEC_SINKS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue
                
                cmd_arg = args[0]  # Command string
                is_tainted = cmd_arg in tainted_vars or cmd_arg in tainted_params
                
                if is_tainted:
                    cmd_str = String(f"{func_name}_{call_addr}_cmd")
                    solver.add(cmd_str == cmd_arg)
                    has_metas = Bool(f"{func_name}_{call_addr}_metas")
                    solver.add(has_metas == self._contains_shell_metas(cmd_str))
                    
                    sanitized = self._check_sanitization(disasm, call_addr, cmd_arg, calls)
                    if not sanitized:
                        source_info = next(((addr, src) for v, (addr, src, _) in sources.items() 
                                           if v in cmd_arg or v == cmd_arg), (None, "unknown"))
                        source_addr, source_func = source_info
                        self._add_potential_finding(func_name, call_addr, target, cmd_arg, source_func, source_addr, True)

        # Step 4: Enhanced indirect sinks
        for call in calls:
            target = call.get("target", "")
            addr = call.get("address", "")
            if target in self.STRING_BUILDERS:
                args = self._get_call_args(disasm, addr)
                if len(args) < 2:
                    continue
                dest = args[0]
                src = args[1:]
                if any(t in src for t in tainted_vars):
                    for sink in calls:
                        sink_addr = sink.get("address", "")
                        if (sink.get("target", "") in self.EXEC_SINKS and 
                            sink_addr > addr and 
                            dest in self._get_call_args(disasm, sink_addr)):
                            source_info = next(((a, s) for v, (a, s, _) in sources.items() 
                                               if v in src), (None, "unknown"))
                            source_addr, source_func = source_info
                            cmd_str = String(f"{func_name}_{sink_addr}_cmd")
                            solver.add(cmd_str == dest)
                            has_metas = Bool(f"{func_name}_{sink_addr}_metas")
                            solver.add(has_metas == self._contains_shell_metas(cmd_str))
                            self._add_potential_finding(func_name, sink_addr, sink.get("target", ""), 
                                                       dest, source_func, source_addr, False)

        # Step 5: Check environment variable injection
        for call in calls:
            if call.get("target", "") == "getenv":
                addr = call.get("address", "")
                args = self._get_call_args(disasm, addr)
                if not args:
                    continue
                env_var = args[0]
                dest = self._get_assigned_var(disasm, addr)
                if dest:
                    for sink in calls:
                        sink_addr = sink.get("address", "")
                        if (sink.get("target", "") in self.EXEC_SINKS and 
                            sink_addr > addr and 
                            dest in self._get_call_args(disasm, sink_addr)):
                            sanitized = self._check_sanitization(disasm, sink_addr, dest, calls)
                            if not sanitized:
                                self._add_potential_finding(func_name, sink_addr, sink.get("target", ""), 
                                                           dest, "getenv", addr, env_var in {"PATH", "LD_PRELOAD"})

    def _contains_shell_metas(self, cmd_str):
        metas = [";", "&", "|", "`", "$(", ">", "<", "!", "#"]
        return sum(cmd_str.contains(m) for m in metas) > 0

    def _check_sanitization(self, disasm: list, call_addr: str, cmd_arg: str, calls: list) -> bool:
        for i, instr in enumerate(disasm):
            if instr.get("address", "") == call_addr:
                for j in range(max(0, i - 30), i):
                    prev = instr.get("instruction", "").upper()
                    if cmd_arg in prev:
                        if any(s in prev for s in {"CMP", "TEST", "CALL"}):
                            for call in calls:
                                if (call.get("address", "") == disasm[j].get("address", "") and 
                                    call.get("target", "") in self.SANITIZATION_FUNCTIONS):
                                    return True
                            if "CMP" in prev or "TEST" in prev:
                                next_instr = disasm[j + 1].get("instruction", "").upper()
                                if "J" in next_instr:
                                    return True
                        # Check for bounds or whitelist
                        if "STRLEN" in prev or "STRN" in prev:
                            return True
        return False

    def _add_potential_finding(self, func_name, addr, sink, cmd_arg, source_func, source_addr, direct=True):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, sink, cmd_arg, source_func, source_addr, direct))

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
                        parts = prev.split(", ")
                        if len(parts) > 1:
                            args.append(parts[1].strip())
                    elif "CALL" in prev:
                        break
        return args[::-1] if args else []

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, sink, cmd_arg, source_func, source_addr, direct in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Check if command matches safe patterns
                    is_safe, safe_reason = self.pattern_matcher.matches(str(cmd_arg))
                    if not is_safe and safe_reason:  # Matched negative pattern (safe)
                        continue

                    # Analyze context for dynamic confidence
                    addr_idx = next((i for i, instr in enumerate(disasm)
                                   if instr.get("address") == addr), -1)

                    indicators = []
                    if addr_idx != -1:
                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                        indicators = ctx.get("indicators", [])

                        # Additional indicators
                        if not ctx.get("has_sanitization"):
                            indicators.append(ConfidenceIndicator.USER_INPUT_DETECTED)
                        if source_func in {"getenv", "argv"}:
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)

                    has_metas = Bool(f"{func_name}_{addr}_metas")
                    if has_metas in model and model.eval(has_metas, model_completion=True):
                        indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    confidence = self.confidence_calc.calculate(indicators)

                    message = f"Command injection in {sink}: unsanitized input '{cmd_arg}' from {source_func} (confidence: {confidence:.2f})"
                    severity = "CRITICAL" if direct else "HIGH"

                    if has_metas in model and model.eval(has_metas, model_completion=True):
                        message += " (contains shell metacharacters)"
                        severity = "CRITICAL"
                    elif not direct:
                        message += " (indirect taint via string construction)"

                    finding_key = (func_name, addr, cmd_arg)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Command Injection",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": "CWE-78",
                            "remediation": self._get_remediation(sink, source_func)
                        })
                        reported.add(finding_key)
                del self._potential_findings

        return findings

    def _get_remediation(self, sink: str, source: str) -> str:
        """Generate remediation guidance."""
        base = f"Avoid {sink} with user input from {source}. "
        if sink == "system":
            return base + "Use execve() with argument array instead of shell interpolation. Validate/whitelist all inputs."
        elif sink in {"popen", "ShellExecute"}:
            return base + "Use direct process execution APIs without shell. Implement strict input validation and whitelisting."
        else:
            return base + "Replace with safe API calls. If unavoidable: validate inputs against whitelist, escape shell metacharacters, use minimal privileges."

def disasm_for_addr(disasm: list, addr: str) -> str:
    for instr in disasm:
        if instr.get("address") == addr:
            return instr.get("instruction", "")
    return ""
