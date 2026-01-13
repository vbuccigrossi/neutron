# detection_modules/format_string.py
from .base_module import DetectionModule
from z3 import Solver, String, Bool, sat
import re
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer,
    PatternMatcher
)

class FormatStringDetector(DetectionModule):
    FORMAT_FUNCTIONS = {
        # Standard output
        "printf", "fprintf", "sprintf", "snprintf",
        "vprintf", "vfprintf", "vsprintf", "vsnprintf",
        "dprintf", "vdprintf",  # POSIX variants

        # Input (also format-string sensitive)
        "scanf", "__isoc99_scanf", "fscanf", "__isoc99_fscanf",
        "sscanf", "__isoc99_sscanf", "vscanf", "vfscanf", "vsscanf",

        # Logging and error functions
        "syslog", "vsyslog",
        "err", "verr", "errx", "verrx", "warn", "vwarn", "warnx", "vwarnx",

        # Less common
        "asprintf", "vasprintf"  # GNU extensions
    }

    # Specifiers that can write to memory => typically flagged as dangerous
    DANGEROUS_SPECIFIERS = {"%n", "%hn", "%hhn", "%ln", "%lln"}

    # We track all known specifiers so we can see how many args a format expects
    ALL_SPECIFIERS = {
        "%d", "%i", "%u", "%x", "%X", "%o", "%s", "%c", "%p",
        "%f", "%e", "%g", "%a", "%n",
        "%hd", "%hu", "%hx", "%ho", "%hn", "%hhn",
        "%ld", "%lu", "%lx", "%lo", "%ln", "%lln"
    }

    # Safe format string patterns (known benign)
    SAFE_FORMAT_PATTERNS = [
        r'^"[^%]*"$',  # No format specifiers
        r'^"(%[sdxpfgieEGaA])+\\n?"$',  # Only safe specifiers with optional newline
        r'^"[^"]*: %[sd]\\n"$',  # Simple error messages
    ]

    def __init__(self):
        """Initialize format string detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=10)
        self.pattern_matcher = PatternMatcher()

        # Add safe patterns to pattern matcher
        for pattern in self.SAFE_FORMAT_PATTERNS:
            self.pattern_matcher.add_negative_pattern(pattern, "Known safe format string")

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        """
        Analyzes each call to known format functions. If the format string is
        missing, user-controlled, or a dangerous literal, it registers a potential finding.
        Otherwise, it is deemed safe and we do not add it to _potential_findings.
        """
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})
        disasm = func.get("disassembly", [])

        for call in calls:
            target = call.get("target", "")
            if target not in self.FORMAT_FUNCTIONS:
                continue

            call_addr = call.get("address", "")
            # Decide which argument index is the format string for each function
            # e.g. fprintf(FILE*, const char*, ...): format is at index=1
            #      syslog(int priority, const char*, ...): format is at index=1
            #      printf(const char*, ...): format is at index=0, etc.
            fmt_arg_idx = 0
            if target in {"fprintf", "vfprintf", "syslog", "err", "verr", "warn", "vwarn", "warnx", "vwarnx"}:
                fmt_arg_idx = 1

            # Extract the arguments from the disassembly
            args = self._get_call_args(disasm, call_addr)

            # If the function call doesn't have enough arguments to even have a format string
            if len(args) <= fmt_arg_idx:
                # This is truly suspicious: missing format string
                solver.add(Bool(f"{func_name}_{call_addr}_fmt_missing"))
                self._add_potential_finding(
                    func_name, call_addr, "missing format string", target, None
                )
                continue

            # The actual format parameter
            fmt_arg = args[fmt_arg_idx]
            is_tainted = False
            fmt_string = None

            # Heuristic to see if the argument is clearly a literal
            if fmt_arg.startswith('"') and fmt_arg.endswith('"'):
                # It's a quoted literal. Extract the content inside quotes
                fmt_string = fmt_arg[1:-1]
            else:
                # Possibly a variable, a register, or something else
                # Check if it's in the known variable set or function parameters
                if fmt_arg in variables or fmt_arg in func.get("parameters", {}):
                    is_tainted = (fmt_arg in tainted_params)
                else:
                    # If it isn't a known variable, assume it might be user-controlled
                    # or at least not proven safe
                    is_tainted = True

            if fmt_string is not None:
                # Check for specifiers
                specifiers = set(re.findall(r'%[a-zA-Z0-9]*', fmt_string))

                # 1) If it has any dangerous specifiers -> we add a finding
                # 2) If there's an argument-count mismatch -> add a finding
                # Otherwise, skip it (safe usage)
                has_dangerous = bool(specifiers & self.DANGEROUS_SPECIFIERS)

                # Count how many specifiers appear (only from recognized specifiers)
                recognized_specs = [s for s in specifiers if s in self.ALL_SPECIFIERS]
                needed_args = len(recognized_specs)
                provided_args = len(args) - (fmt_arg_idx + 1)  # e.g. for printf(fmt, X, Y) => 2 args

                mismatch = (provided_args < needed_args)

                if has_dangerous:
                    self._add_potential_finding(
                        func_name, call_addr,
                        "literal format string with %n", target, fmt_string
                    )
                elif mismatch:
                    self._add_potential_finding(
                        func_name, call_addr,
                        "argument count mismatch", target, fmt_string
                    )
                else:
                    # It's a literal with no dangerous specifiers,
                    # and the argument counts appear fine => SAFE => skip
                    pass

            else:
                # The format argument is not a literal => might be user/tainted
                if is_tainted:
                    # We add a potential finding only if it's truly user-controlled
                    # or at least 'tainted' in analysis
                    fmt_content = String(f"{func_name}_{call_addr}_fmt_content")
                    solver.add(fmt_content != "")
                    # For each dangerous specifier, define a boolean var we might satisfy
                    for spec in self.DANGEROUS_SPECIFIERS:
                        solver.add(Bool(f"{func_name}_{call_addr}_has_{spec.replace('%', '')}"))
                    self._add_potential_finding(
                        func_name, call_addr, "tainted format string", target, None
                    )
                else:
                    # It's non-literal but not flagged as tainted => skip
                    pass

    def _add_potential_finding(self, func_name, addr, reason, target, fmt_string):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, addr, reason, target, fmt_string))

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        """
        Naive approach: Look backwards from 'call_addr' for up to ~5 lines,
        collecting what's in MOV or PUSH instructions as potential arguments.

        Real compilers can do more complex parameter setup, but this is
        a workable heuristic for small examples.
        """
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                # Look backward
                for j in range(max(0, i - 5), i):
                    prev = disasm[j].get("instruction", "")
                    # If line has something like: "PUSH something" or "MOV rdi, something"
                    if "MOV" in prev or "PUSH" in prev:
                        try:
                            arg = prev.split(", ")[1].strip()
                            args.append(arg)
                        except IndexError:
                            pass
                break
        # Reverse to get arguments in the correct left-to-right order
        return args[::-1]

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        """
        If the solver says 'sat', we interpret any Z3 constraints and produce final findings.
        Otherwise, if 'unsat' or 'unknown', we skip.
        """
        findings = []
        func_name = func.get("name", "unknown")
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                reported = set()
                for f_name, addr, reason, target, fmt_string in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Check if format string matches safe patterns
                    if fmt_string:
                        is_safe, safe_reason = self.pattern_matcher.matches(fmt_string)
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
                        if ctx.get("input_source") == "user_controlled":
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)

                    severity = "HIGH"
                    message = f"Potential format string vulnerability in call to {target}: {reason}"

                    if reason == "missing format string":
                        # If the solver says that missing-format-string path is feasible
                        if model.eval(Bool(f"{func_name}_{addr}_fmt_missing"), model_completion=True):
                            severity = "CRITICAL"
                            message = f"Format string missing in call to {target} (e.g., {target}(user_input))"
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    elif reason == "tainted format string":
                        # If any dangerous spec var is true => escalate severity
                        has_dangerous = False
                        for spec in self.DANGEROUS_SPECIFIERS:
                            spec_var = f"{func_name}_{addr}_has_{spec.replace('%', '')}"
                            # Check if it's declared and true
                            if spec_var in [d.name() for d in model.decls()] and \
                               model.eval(Bool(spec_var), model_completion=True):
                                has_dangerous = True
                                break
                        if has_dangerous:
                            severity = "CRITICAL"
                            message += " (may include write-capable specifier like %n)"
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    elif reason == "literal format string with %n":
                        severity = "CRITICAL"
                        message += f" (format: '{fmt_string}')"
                        indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    elif reason == "argument count mismatch":
                        # Optionally provide detail
                        message += f" (format: '{fmt_string}')"

                    confidence = self.confidence_calc.calculate(indicators)
                    message += f" (confidence: {confidence:.2f})"

                    finding_key = (func_name, addr, reason)
                    if finding_key not in reported:
                        # Provide some basic context from the disassembly, etc.
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Format String Issue",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": "CWE-134",
                            "remediation": self._get_remediation(target, reason)
                        })
                        reported.add(finding_key)

                del self._potential_findings  # Clean up

        return findings

    def _get_remediation(self, target: str, reason: str) -> str:
        """Generate remediation guidance."""
        if reason == "missing format string":
            return f"Always provide a format string literal as first argument to {target}. Use {target}(\"%s\", user_input) instead of {target}(user_input)."
        elif reason == "tainted format string":
            return f"Never use user-controlled format strings. Replace with static format: {target}(\"%s\", user_input) or use safe formatting functions."
        elif "with %n" in reason:
            return "Remove %n specifier which allows arbitrary memory writes. Use return values or safe output methods instead."
        else:
            return f"Ensure format string matches argument count. Use compiler warnings (-Wformat) and validate format strings at compile time."

