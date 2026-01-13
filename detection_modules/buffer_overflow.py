# detection_modules/buffer_overflow.py
from .base_module import DetectionModule
from z3 import Solver, Int, Bool, If, And, sat
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer
)

# detection_modules/buffer_overflow.py (updated UNSAFE_FUNCTIONS)
class BufferOverflowDetector(DetectionModule):
    UNSAFE_FUNCTIONS = {
        # String functions
        "sprintf", "vsprintf", "snprintf", "vsnprintf",
        "strcpy", "strncpy", "strcat", "strncat",
        "gets", "fgets",  # fgets can overflow if size arg is mishandled
        "strdup", "strndup",  # Allocation-based, but can overflow if input is too large
        "wcscpy", "wcsncpy", "wcscat", "wcsncat",  # Wide-character versions

        # Memory functions
        "memcpy", "memmove", "bcopy", "memccpy",
        "memset",  # Can overflow if size exceeds buffer

        # Input functions
        "scanf", "__isoc99_scanf", "fscanf", "__isoc99_fscanf",
        "sscanf", "__isoc99_sscanf", "vscanf", "vfscanf", "vsscanf",
        "read", "fread",  # Raw input can overflow if unchecked

        # Misc
        "strlcpy", "strlcat",  # Safer, but can truncate or overflow if misused
        "rawmemchr", "strchr", "strrchr"  # Can lead to overflows in pointer misuse
    }

    def __init__(self):
        """Initialize buffer overflow detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def _extract_buffer_size(self, var_type: str) -> int:
        try:
            if "[" in var_type and "]" in var_type:
                size_str = var_type.split("[")[1].rstrip("]")
                return int(size_str)
        except (ValueError, IndexError):
            return None
        return None

    def _get_copy_size_from_disasm(self, disasm: list, call_addr: str) -> int:
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 5), i):
                    prev_instr = disasm[j].get("instruction", "")
                    if "MOV" in prev_instr and "EDX" in prev_instr:
                        try:
                            size = prev_instr.split(", ")[1]
                            return int(size, 0)
                        except (ValueError, IndexError):
                            pass
        return None

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        variables = func.get("variables", {})
        disasm = func.get("disassembly", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        mem_accesses = func.get("memory_accesses", [])
    
        for var_name, var_info in variables.items():
            var_type = var_info.get("type", "")
            buf_size = self._extract_buffer_size(var_type)
            if buf_size is None:
                continue
    
            input_len = Int(f"{func_name}_{var_name}_input_len")
            solver.add(input_len >= 0)
    
            # Check unsafe function calls
            for call in calls:
                target = call.get("target", "")
                call_addr = call.get("address", "")
                if target in self.UNSAFE_FUNCTIONS:
                    param_involved = any(p in tainted_params for p in func.get("parameters", {}).keys())
                    
                    if target in {"sprintf", "vsprintf", "snprintf", "vsnprintf", "strcpy", "gets",
                                "scanf", "__isoc99_scanf", "fscanf", "__isoc99_fscanf",
                                "sscanf", "__isoc99_sscanf", "vscanf", "vfscanf", "vsscanf"}:
                        solver.add(input_len > buf_size)
                    
                    elif target in {"strncpy", "memcpy", "memmove", "bcopy", "memccpy", "memset",
                                  "strlcpy", "fread", "read"}:
                        copy_size = self._get_copy_size_from_disasm(disasm, call_addr)
                        if copy_size is not None and copy_size > buf_size:
                            solver.add(input_len == copy_size)
                        else:
                            solver.add(input_len > buf_size)
                    
                    elif target in {"strcat", "strncat", "strlcat", "wcscat", "wcsncat"}:
                        if target in {"strcat", "wcscat"}:
                            solver.add(input_len > buf_size)
                        else:
                            copy_size = self._get_copy_size_from_disasm(disasm, call_addr)
                            if copy_size is not None and copy_size > buf_size:
                                solver.add(input_len == copy_size)
    
            # Check pointer arithmetic and loops
            for access in mem_accesses:
                operand = access.get("operand", "")
                addr = access.get("address", "")
                if var_name in operand and "ptr" in operand.lower():
                    try:
                        offset = int(operand.split("+")[1].split("]")[0].strip(), 0)
                        if offset >= buf_size:
                            solver.add(input_len > buf_size)
                            # Tag this as a pointer overflow for reporting
                            self._add_potential_finding(func_name, var_name, addr, "pointer arithmetic overflow")
                    except (ValueError, IndexError):
                        pass
    
            # Look for loops in disassembly
            loop_bounds = self._detect_loop_bounds(disasm, var_name)
            if loop_bounds and loop_bounds["max_iter"] > buf_size:
                solver.add(input_len > buf_size)
                self._add_potential_finding(func_name, var_name, loop_bounds["address"], "loop overflow")
    
    def _add_potential_finding(self, func_name, var_name, addr, reason):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((func_name, var_name, addr, reason))
    
    def _detect_loop_bounds(self, disasm: list, var_name: str) -> dict:
        for i, instr in enumerate(disasm):
            if "LOOP" in instr.get("instruction", "").upper() or "J" in instr.get("instruction", ""):  # Jump/loop indicators
                for j in range(max(0, i - 5), i):
                    prev = disasm[j]
                    if var_name in prev.get("instruction", "") and "CMP" in prev.get("instruction", ""):
                        try:
                            bound = int(prev.get("instruction", "").split(", ")[1], 0)
                            return {"max_iter": bound, "address": instr.get("address", "")}
                        except (ValueError, IndexError):
                            pass
        return None
   
    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        variables = func.get("variables", {})
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            reported = set()

            # Function call-based overflows
            for decl in model.decls():
                if "input_len" in decl.name():
                    input_len = model[decl].as_long()
                    var_name = decl.name().split("_")[1]
                    var_info = variables.get(var_name, {})
                    buf_size = self._extract_buffer_size(var_info.get("type", ""))

                    if buf_size is not None and input_len > buf_size:
                        for call in calls:
                            target = call.get("target", "")
                            call_addr = call.get("address", "")
                            if target in self.UNSAFE_FUNCTIONS:
                                copy_size = self._get_copy_size_from_disasm(func.get("disassembly", []), call_addr)
                                if (target in {"sprintf", "vsprintf", "snprintf", "vsnprintf", "strcpy", "gets",
                                             "scanf", "__isoc99_scanf", "fscanf", "__isoc99_fscanf",
                                             "sscanf", "__isoc99_sscanf", "vscanf", "vfscanf", "vsscanf"} or
                                    (copy_size is not None and copy_size > buf_size)):

                                    # Analyze context for dynamic confidence
                                    addr_idx = next((i for i, instr in enumerate(disasm)
                                                   if instr.get("address") == call_addr), -1)

                                    indicators = []
                                    if addr_idx != -1:
                                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                                        indicators = ctx.get("indicators", [])

                                        # Additional indicators
                                        if ctx.get("input_source") == "user_controlled":
                                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)
                                        if input_len - buf_size > 16:  # Severe overflow
                                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                                    confidence = self.confidence_calc.calculate(indicators)

                                    message = f"Input length {input_len} exceeds buffer '{var_name}' size {buf_size} in call to {target} (confidence: {confidence:.2f})"
                                    finding_key = (func_name, var_name, call_addr)
                                    context = self._get_context(func, call_addr, options.get("binary_path", "N/A"))

                                    if finding_key not in reported:
                                        findings.append({
                                            "function": func_name,
                                            "vulnerability": "Buffer Overflow",
                                            "message": message,
                                            "severity": "CRITICAL" if input_len - buf_size > 8 else "HIGH",
                                            "confidence": confidence,
                                            "address": call_addr,
                                            "file": options.get("binary_path", "N/A"),
                                            "context": context,
                                            "cwe": "CWE-120",
                                            "remediation": self._get_remediation(target, var_name, buf_size)
                                        })
                                        reported.add(finding_key)

            # Implicit overflows (pointers, loops)
            if hasattr(self, "_potential_findings"):
                for f_name, v_name, addr, reason in self._potential_findings:
                    if f_name == func_name and v_name in variables:
                        buf_size = self._extract_buffer_size(variables[v_name].get("type", ""))
                        if buf_size:
                            input_len = max([model[d].as_long() for d in model.decls() if v_name in d.name() and "input_len" in d.name()] + [0])
                            if input_len > buf_size:
                                # Context analysis
                                addr_idx = next((i for i, instr in enumerate(disasm)
                                               if instr.get("address") == addr), -1)

                                indicators = []
                                if addr_idx != -1:
                                    ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                                    indicators = ctx.get("indicators", [])

                                confidence = self.confidence_calc.calculate(indicators)

                                message = f"Input length {input_len} exceeds buffer '{v_name}' size {buf_size} due to {reason} (confidence: {confidence:.2f})"
                                finding_key = (func_name, v_name, addr)
                                context = self._get_context(func, addr, options.get("binary_path", "N/A"))

                                if finding_key not in reported:
                                    findings.append({
                                        "function": func_name,
                                        "vulnerability": "Buffer Overflow",
                                        "message": message,
                                        "severity": "CRITICAL" if input_len - buf_size > 8 else "HIGH",
                                        "confidence": confidence,
                                        "address": addr,
                                        "file": options.get("binary_path", "N/A"),
                                        "context": context,
                                        "cwe": "CWE-120",
                                        "remediation": self._get_remediation("", v_name, buf_size)
                                    })
                                    reported.add(finding_key)
                del self._potential_findings  # Clean up

        return findings

    def _get_remediation(self, func_name: str, var_name: str, buf_size: int) -> str:
        """Generate remediation guidance."""
        if func_name in {"strcpy", "strcat", "sprintf", "gets"}:
            return f"Replace {func_name} with safer alternatives: strncpy/strncat/snprintf with size {buf_size}, or use bounds-checked wrappers"
        elif func_name in {"memcpy", "memmove", "read", "fread"}:
            return f"Validate input size before {func_name}: ensure size <= {buf_size} bytes"
        else:
            return f"Add bounds checking before writing to '{var_name}': validate size <= {buf_size} bytes" 
