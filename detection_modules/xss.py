# detection_modules/xss.py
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

class XSSDetector(DetectionModule):
    """
    Detects Cross-Site Scripting (XSS) vulnerabilities by tracking user input
    flow into HTML/JavaScript output contexts without proper encoding.

    Covers:
    - Reflected XSS (user input → immediate output)
    - Stored XSS (user input → database → output)
    - DOM-based XSS (client-side JavaScript manipulation)
    - Missing output encoding
    - Unsafe HTML contexts
    """

    # HTML/JavaScript output sinks
    OUTPUT_SINKS = {
        # C/C++
        "printf", "fprintf", "sprintf", "snprintf",
        "write", "send", "puts", "fputs",

        # Web-specific output
        "echo", "print",  # PHP
        "Response.Write", "Response.Output",  # ASP.NET
        "out.print", "out.println",  # Java JSP
        "document.write", "document.writeln",  # JavaScript

        # Template engines
        "render", "render_template",  # Flask/Django
        "res.send", "res.write",  # Express.js
    }

    # Unsafe DOM manipulation (JavaScript)
    DOM_SINKS = {
        "innerHTML", "outerHTML",
        "insertAdjacentHTML",
        "document.write", "document.writeln",
        "eval", "setTimeout", "setInterval",  # Code execution
        "location.href", "location.replace",  # URL manipulation
        "setAttribute"  # Attribute injection
    }

    # Safe encoding functions
    SAFE_ENCODING = {
        "htmlspecialchars", "htmlentities",  # PHP
        "html.escape", "escape",  # Python
        "encodeHTML", "escapeHTML",  # JavaScript
        "HtmlEncode", "JavaScriptEncode",  # .NET
        "encodeForHTML", "encodeForJavaScript",  # ESAPI
        "sanitize", "clean"  # General sanitizers
    }

    # Input sources
    INPUT_SOURCES = {
        "argv", "argc", "getenv", "getopt",
        "read", "fread", "recv", "recvfrom",
        "scanf", "fscanf", "sscanf", "gets", "fgets", "getline",
        "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER",  # PHP
        "request.args", "request.form", "request.json", "request.cookies",  # Python
        "req.query", "req.body", "req.params", "req.cookies",  # Node.js
        "HttpServletRequest.getParameter",  # Java
        "Request.QueryString", "Request.Form"  # ASP.NET
    }

    # Dangerous HTML contexts
    DANGEROUS_CONTEXTS = {
        "script": "JavaScript context",
        "onerror": "Event handler",
        "onclick": "Event handler",
        "onload": "Event handler",
        "href": "URL context",
        "src": "URL context",
        "style": "CSS context"
    }

    # XSS payload patterns for detection
    XSS_PATTERNS = [
        r"<script[^>]*>",
        r"javascript:",
        r"on\w+\s*=",  # Event handlers
        r"<iframe",
        r"<img[^>]+src",
        r"eval\s*\(",
    ]

    def __init__(self):
        """Initialize XSS detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.85)
        self.context_analyzer = ContextAnalyzer(window_size=20)
        self.pattern_matcher = PatternMatcher()

        # Add safe patterns (properly encoded output)
        safe_patterns = [
            r'htmlspecialchars\([^)]+\)',
            r'htmlentities\([^)]+\)',
            r'escape\([^)]+\)',
        ]
        for pattern in safe_patterns:
            self.pattern_matcher.add_negative_pattern(pattern, "Properly encoded output")

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        strings = func.get("strings", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})

        # Step 1: Identify taint sources (user input)
        taint_sources = {}
        for call in calls:
            target = call.get("target", "")
            if target in self.INPUT_SOURCES or any(src in target for src in self.INPUT_SOURCES):
                call_addr = call.get("address", "")
                dest = self._get_assigned_var(disasm, call_addr)
                if dest:
                    taint_sources[dest] = (call_addr, target)

        # Track tainted parameters
        for param in tainted_params:
            taint_sources[param] = ("param", param)

        # Step 2: Propagate taint through assignments and operations
        tainted_vars = set(taint_sources.keys())

        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                parts = operand.split("=", 1)
                if len(parts) == 2:
                    dest = parts[0].strip()
                    src = parts[1].strip()
                    if any(t in src for t in tainted_vars):
                        tainted_vars.add(dest)

        # Step 3: Check output sinks for tainted data
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.OUTPUT_SINKS or any(sink in target for sink in self.OUTPUT_SINKS):
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue

                # Check if any argument is tainted
                for arg in args:
                    is_tainted = (arg in tainted_vars or
                                 any(t in arg for t in tainted_vars))

                    if is_tainted:
                        # Check if there's encoding before output
                        has_encoding = self._has_encoding(disasm, calls, call_addr, arg)

                        # Check HTML context
                        html_context = self._detect_html_context(disasm, strings, call_addr)

                        # Model in Z3
                        output_str = String(f"{func_name}_{call_addr}_output")
                        solver.add(output_str != "")

                        is_vulnerable = Bool(f"{func_name}_{call_addr}_xss")
                        solver.add(is_vulnerable == (not has_encoding))

                        source_info = self._find_taint_source(arg, taint_sources, tainted_vars)

                        self._add_potential_finding(
                            func_name, call_addr, target, arg,
                            source_info[0], source_info[1],
                            html_context, has_encoding, "reflected"
                        )

        # Step 4: Check DOM manipulation (JavaScript-like patterns)
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.DOM_SINKS or any(dom in target for dom in self.DOM_SINKS):
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue

                for arg in args:
                    is_tainted = (arg in tainted_vars or
                                 any(t in arg for t in tainted_vars))

                    if is_tainted:
                        dom_context = self._identify_dom_context(target)

                        solver.add(Bool(f"{func_name}_{call_addr}_dom_xss") == True)

                        source_info = self._find_taint_source(arg, taint_sources, tainted_vars)

                        self._add_potential_finding(
                            func_name, call_addr, target, arg,
                            source_info[0], source_info[1],
                            dom_context, False, "dom-based"
                        )

        # Step 5: Check for stored XSS patterns (data persistence)
        storage_functions = {"fwrite", "fprintf", "write", "send", "INSERT", "UPDATE"}
        retrieval_functions = {"fread", "read", "recv", "SELECT"}

        stored_data = {}
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            # Track data being stored
            if any(sf in target for sf in storage_functions):
                args = self._get_call_args(disasm, call_addr)
                for arg in args:
                    if any(t in arg for t in tainted_vars):
                        stored_data[arg] = call_addr

        # Check if stored data is later output without encoding
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if any(rf in target for rf in retrieval_functions):
                dest = self._get_assigned_var(disasm, call_addr)
                if dest and dest in stored_data:
                    # This data was stored from tainted input
                    # Check if it's later output
                    for output_call in calls:
                        output_target = output_call.get("target", "")
                        output_addr = output_call.get("address", "")

                        if output_target in self.OUTPUT_SINKS:
                            output_args = self._get_call_args(disasm, output_addr)
                            if dest in str(output_args):
                                has_encoding = self._has_encoding(disasm, calls, output_addr, dest)

                                if not has_encoding:
                                    self._add_potential_finding(
                                        func_name, output_addr, output_target, dest,
                                        "stored_data", stored_data[dest],
                                        "stored context", False, "stored"
                                    )

    def _has_encoding(self, disasm: list, calls: list, output_addr: str, arg: str) -> bool:
        """Check if output is properly encoded before being sent."""
        output_idx = self._find_addr_index(disasm, output_addr)
        if output_idx == -1:
            return False

        # Look backwards for encoding function calls
        for call in calls:
            target = call.get("target", "")
            if target in self.SAFE_ENCODING or any(enc in target for enc in self.SAFE_ENCODING):
                enc_addr = call.get("address", "")
                enc_idx = self._find_addr_index(disasm, enc_addr)

                # Check if encoding is applied to our argument before output
                if enc_idx != -1 and enc_idx < output_idx and (output_idx - enc_idx) < 15:
                    # Check if the same variable is involved
                    enc_args = self._get_call_args(disasm, enc_addr)
                    if arg in str(enc_args):
                        return True

        return False

    def _detect_html_context(self, disasm: list, strings: list, addr: str) -> str:
        """Detect the HTML context where output occurs."""
        # Check nearby strings for HTML context clues
        for s in strings:
            string_val = s.get("string", "")
            for context, desc in self.DANGEROUS_CONTEXTS.items():
                if context in string_val.lower():
                    return desc

        return "HTML content"

    def _identify_dom_context(self, sink: str) -> str:
        """Identify specific DOM manipulation context."""
        if "innerHTML" in sink or "outerHTML" in sink:
            return "HTML injection"
        elif "eval" in sink or "setTimeout" in sink:
            return "JavaScript execution"
        elif "location" in sink:
            return "URL manipulation"
        elif "setAttribute" in sink:
            return "Attribute injection"
        else:
            return "DOM manipulation"

    def _find_taint_source(self, arg: str, taint_sources: dict, tainted_vars: set) -> tuple:
        """Find original source of tainted data."""
        if arg in taint_sources:
            return taint_sources[arg]

        for tainted_var in tainted_vars:
            if tainted_var in arg:
                if tainted_var in taint_sources:
                    return taint_sources[tainted_var]

        return ("unknown", "user_input")

    def _find_addr_index(self, disasm: list, addr: str) -> int:
        """Find index of address in disassembly."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == addr:
                return i
        return -1

    def _get_assigned_var(self, disasm: list, call_addr: str) -> str:
        """Get variable assigned from function call."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(i, min(i + 5, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "MOV" in next_instr and ("=" in next_instr or "," in next_instr):
                        return next_instr.split("=")[0].strip() if "=" in next_instr else next_instr.split(",")[0].strip()
        return None

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        """Extract function call arguments."""
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):
                        parts = prev.split(", ")
                        if len(parts) > 1:
                            args.append(parts[1].strip())
                    elif "CALL" in prev:
                        break
        return args[::-1] if args else []

    def _add_potential_finding(self, func_name, addr, sink, arg, source_func,
                               source_addr, html_context, has_encoding, xss_type):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((
            func_name, addr, sink, arg, source_func,
            source_addr, html_context, has_encoding, xss_type
        ))

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, sink, arg, source_func, source_addr, html_context, has_encoding, xss_type in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Analyze context for dynamic confidence
                    addr_idx = next((i for i, instr in enumerate(disasm)
                                   if instr.get("address") == addr), -1)

                    indicators = []
                    if addr_idx != -1:
                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                        indicators = ctx.get("indicators", [])

                        # XSS-specific indicators
                        if not has_encoding:
                            indicators.append(ConfidenceIndicator.USER_INPUT_DETECTED)
                        if source_func in self.INPUT_SOURCES:
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)
                        if xss_type in ["dom-based", "stored"]:
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    confidence = self.confidence_calc.calculate(indicators)

                    message = f"{xss_type.upper()} XSS in {sink}: user input from {source_func} → {html_context}"
                    if not has_encoding:
                        message += " without encoding"

                    message += f" (confidence: {confidence:.2f})"

                    # Severity based on type and context
                    if xss_type == "stored":
                        severity = "CRITICAL"
                    elif xss_type == "dom-based":
                        severity = "HIGH"
                    elif not has_encoding:
                        severity = "CRITICAL"
                    else:
                        severity = "HIGH"

                    finding_key = (func_name, addr, arg)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Cross-Site Scripting (XSS)",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": "CWE-79",
                            "remediation": self._get_remediation(xss_type, html_context, sink)
                        })
                        reported.add(finding_key)

                del self._potential_findings

        return findings

    def _get_remediation(self, xss_type: str, html_context: str, sink: str) -> str:
        """Generate remediation guidance."""
        base = f"""XSS Remediation for {xss_type} XSS in {html_context}:

1. **Context-Appropriate Encoding (REQUIRED):**

"""
        if "HTML" in html_context or "content" in html_context:
            base += """   **HTML Context:**
   ```
   PHP:        echo htmlspecialchars($user_input, ENT_QUOTES, 'UTF-8');
   Python:     html.escape(user_input)
   JavaScript: element.textContent = userInput; // Use textContent, not innerHTML
   Java:       StringEscapeUtils.escapeHtml4(userInput)
   ```

"""
        if "JavaScript" in html_context or "execution" in html_context:
            base += """   **JavaScript Context:**
   ```
   Use JSON encoding:
   PHP:        json_encode($user_input, JSON_HEX_TAG | JSON_HEX_AMP);
   JavaScript: JSON.stringify(userInput)

   Avoid eval(), setTimeout(), setInterval() with user input
   ```

"""
        if "URL" in html_context or "href" in html_context:
            base += """   **URL Context:**
   ```
   PHP:        urlencode($user_input)
   Python:     urllib.parse.quote(user_input)
   JavaScript: encodeURIComponent(userInput)

   Validate URL schemes (allow only http/https)
   ```

"""
        base += """2. **Defense in Depth:**
   - Implement Content Security Policy (CSP)
   - Use HTTPOnly and Secure flags on cookies
   - Validate input (whitelist approach)
   - Use templating engines with auto-escaping

3. **Framework-Specific:**
   - React/Vue: Use {userInput} (auto-escapes)
   - Django: Use {{ user_input }} (auto-escapes)
   - Flask: Use {{ user_input|e }}
   - JSP: Use <c:out value="${userInput}"/>

4. **What NOT to do:**
   - ❌ innerHTML = userInput
   - ❌ eval(userInput)
   - ❌ Blacklist-based filtering
   - ❌ Client-side only validation

5. **Testing:**
   - Use OWASP ZAP or Burp Suite
   - Test payloads: <script>alert(1)</script>
   - Test in all contexts (HTML, JS, URL, CSS)

**Remember:** Context-appropriate encoding is essential. HTML encoding doesn't protect JavaScript context!"""

        return base
