import re
from z3 import Solver, Int, sat
from .base_module import DetectionModule

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer
)

class PatchedDecompiledOverflowDetector(DetectionModule):
    """
    Specifically handles lines like:
      sprintf(buf, "%s", input);
      builtin_strncpy(buf + sVar1, "extra", 6);
      __isoc99_scanf(&DAT_00102004, buf);
      __isoc99_fscanf(stdin, &DAT_00102007, buf);
      memcpy(buf, input, 0x40);
    from Ghidra's decompiled snippet.
    """

    # We treat these as "possibly unsafe" if the final argument is a local buffer
    UNSAFE_PATTERNS = {
        "__isoc99_scanf", "__isoc99_fscanf", "memcpy", "sprintf", "builtin_strncpy", "strncpy", "strcpy"
        # etc.
    }

    def __init__(self):
        """Initialize detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=12)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        self.solver = solver
        self.func = func
        self.func_name = func.get("name", "unknown")

        # Track local buffers
        self.local_bufs = {}  # varname -> (z3Sym, size)
        local_vars = func.get("local_variables", {})
        for var_name, var_info in local_vars.items():
            m = re.search(r"\[(\d+)\]", var_info.get("type",""))
            if m:
                size = int(m.group(1))
                sym = Int(f"{self.func_name}_{var_name}_len")
                solver.add(sym >= 0, sym <= 65535)
                self.local_bufs[var_name] = (sym, size)

        # Pointer params
        self.param_ptrs = {}  # param_name -> z3Sym
        params = func.get("parameters", {})
        for pname, pinfo in params.items():
            ptype = pinfo.get("data_type","")
            if "char" in ptype and "*" in ptype:
                psym = Int(f"{self.func_name}_{pname}_len")
                solver.add(psym >= 0, psym <= 65535)
                self.param_ptrs[pname] = psym

        # Now parse lines
        decomp = func.get("decompiled","")
        if not decomp:
            return

        lines = [l.strip() for l in decomp.split("\n") if l.strip()]
        for line in lines:
            self._parse_line(line)

    def _parse_line(self, line: str):
        """
        Look for patterns like:
          sprintf(buf, ...
          builtin_strncpy(buf + sVar1, "extra", 6);
          __isoc99_scanf(&DAT_00102004, buf);
          memcpy(buf, input, 0x40);
        Then set constraints if we see a local buffer or param pointer involved.
        """
        # Quick match for function calls: "(\w+)\((.*)\)"
        call_re = re.match(r"([A-Za-z0-9_]+)\s*\(([^)]*)\)", line)
        if not call_re:
            return
        fn_name = call_re.group(1)
        if fn_name not in self.UNSAFE_PATTERNS:
            return  # ignore

        arg_str = call_re.group(2)  # everything in the parens
        arg_list = [a.strip() for a in arg_str.split(",")]

        # We do some special case logic:

        if fn_name in {"__isoc99_scanf", "__isoc99_fscanf"}:
            # Typically the last argument is the local buffer
            if len(arg_list) < 2:
                return
            last_arg = arg_list[-1]
            (sym, cap) = self._match_local_buf(last_arg)
            if sym is not None:
                # unbounded read => sym > cap
                self.solver.add(sym > cap)

        elif fn_name in {"memcpy", "strncpy", "builtin_strncpy"}:
            # Usually 3 arguments: e.g. memcpy(buf, input, 0x40)
            if len(arg_list) < 3:
                return
            dst = arg_list[0]
            src = arg_list[1]
            length_str = arg_list[2]
            (dstSym, dstCap) = self._match_local_buf(dst)
            srcSym = self._match_param_ptr(src)

            # parse length if possible
            try:
                length_val = int(length_str, 0)  # handle 0x40
            except ValueError:
                length_val = None

            if (dstSym is not None) and (dstCap is not None):
                if length_val and length_val > dstCap:
                    # Force param or buffer to be that big so we have an overflow scenario
                    if srcSym is not None:
                        self.solver.add(srcSym >= length_val)
                    else:
                        # We can do solver.add(dstSym > dstCap) or something if the source is also a local buf
                        # but let’s assume param pointer
                        pass
                else:
                    # We can do a general “param_len > dstCap” if src is param
                    if srcSym is not None:
                        self.solver.add(srcSym > dstCap)

        elif fn_name == "sprintf":
            # e.g. sprintf(buf, "%s", input)
            # Typically 2 or 3 arguments
            if len(arg_list) < 2:
                return
            dst = arg_list[0]
            # Usually the last argument is the user data if you do sprintf(buf, "%s", input)
            if len(arg_list) > 2:
                user_data = arg_list[2]
            else:
                user_data = None

            (dstSym, dstCap) = self._match_local_buf(dst)
            if user_data is not None:
                srcSym = self._match_param_ptr(user_data)
                if (dstSym is not None) and (srcSym is not None):
                    self.solver.add(srcSym > dstCap)

    def _match_local_buf(self, expr: str):
        """
        If the expression references 'buf', or 'buf + something', we can guess it's the same local var 'buf'.
        We'll do a naive substring check. You could do more advanced logic if needed.
        """
        for var_name in self.local_bufs:
            if var_name in expr:
                return self.local_bufs[var_name]
        return (None, None)

    def _match_param_ptr(self, expr: str):
        """
        If the expression references the param pointer 'input', we return the symbolic length, else None
        """
        for pname in self.param_ptrs:
            if pname in expr:
                return self.param_ptrs[pname]
        return None

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        if solver.check() == sat:
            model = solver.model()
            # Check if local buffers ended up with a model that shows a bigger input
            for var_name, (sym, cap) in self.local_bufs.items():
                if sym in model:
                    val = model[sym].as_long()
                    if val > cap:
                        severity = "HIGH" if val - cap <= 8 else "CRITICAL"
                        findings.append({
                            "function": func.get("name","unknown"),
                            "vulnerability": "Stack Buffer Overflow",
                            "message": (f"Detected scenario: input length {val} > buffer {var_name} size {cap}"),
                            "severity": severity,
                            "address": str(func.get("address","")),
                            "context": "Parsed from Ghidra lines with special patterns.",
                            "file": options.get("binary_path","N/A")
                        })
        return findings

