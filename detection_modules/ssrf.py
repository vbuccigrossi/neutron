# detection_modules/ssrf.py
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

class SSRFDetector(DetectionModule):
    """
    Detects Server-Side Request Forgery (SSRF) vulnerabilities by tracking
    user-controlled input flowing into URL/HTTP request functions.

    Covers:
    - HTTP request functions with user-controlled URLs
    - File access with user-controlled paths (file:// SSRF)
    - Missing URL validation/whitelisting
    - Internal network access (127.0.0.1, 169.254.*, 10.*, 192.168.*)
    - Cloud metadata endpoints (169.254.169.254)
    """

    # HTTP/URL request functions (sinks)
    HTTP_REQUEST_FUNCTIONS = {
        # C/C++
        "curl_easy_setopt", "curl_easy_perform",
        "wget", "fetch",

        # Python
        "urllib.request.urlopen", "urllib.request.urlretrieve",
        "requests.get", "requests.post", "requests.request",
        "httplib.request", "http.client.request",

        # Java
        "HttpURLConnection.openConnection",
        "URL.openStream", "URL.openConnection",
        "HttpClient.execute",

        # JavaScript/Node.js
        "fetch", "axios.get", "axios.post",
        "http.request", "https.request",
        "XMLHttpRequest.open",

        # PHP
        "file_get_contents", "curl_exec",
        "fopen", "readfile",

        # .NET
        "HttpWebRequest", "WebClient.DownloadString",
        "HttpClient.GetAsync"
    }

    # File access functions (can be SSRF via file://)
    FILE_ACCESS_FUNCTIONS = {
        "fopen", "open", "readfile",
        "file_get_contents", "file",
        "include", "require", "include_once", "require_once"
    }

    # Input sources
    INPUT_SOURCES = {
        "argv", "argc", "getenv", "getopt",
        "read", "fread", "recv", "recvfrom",
        "scanf", "fscanf", "sscanf", "gets", "fgets", "getline",
        "$_GET", "$_POST", "$_REQUEST", "$_COOKIE",
        "request.args", "request.form", "request.json",
        "req.query", "req.body", "req.params",
        "HttpServletRequest.getParameter",
        "Request.QueryString", "Request.Form"
    }

    # URL validation functions (safe if used correctly)
    URL_VALIDATION_FUNCTIONS = {
        "parse_url", "filter_var",  # PHP
        "urlparse", "urllib.parse.urlparse",  # Python
        "URL", "new URL",  # JavaScript
        "Uri.TryCreate",  # .NET
        "URLValidator"  # Various
    }

    # Dangerous URL schemes
    DANGEROUS_SCHEMES = {
        "file://": "Local file access",
        "gopher://": "Protocol manipulation",
        "dict://": "Dictionary protocol",
        "ftp://": "FTP access",
        "tftp://": "TFTP access",
        "ldap://": "LDAP query",
        "jar://": "JAR file access"
    }

    # Internal/private IP patterns
    INTERNAL_IP_PATTERNS = [
        r"127\.0\.0\.[0-9]{1,3}",  # Localhost
        r"localhost",
        r"0\.0\.0\.0",
        r"169\.254\.[0-9]{1,3}\.[0-9]{1,3}",  # Link-local (AWS metadata)
        r"10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",  # Private Class A
        r"172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}",  # Private Class B
        r"192\.168\.[0-9]{1,3}\.[0-9]{1,3}",  # Private Class C
        r"::1",  # IPv6 localhost
        r"fe80::",  # IPv6 link-local
    ]

    # Cloud metadata endpoints
    CLOUD_METADATA = {
        "169.254.169.254": "AWS/GCP/Azure metadata",
        "metadata.google.internal": "GCP metadata",
        "169.254.169.254/latest/meta-data": "AWS instance metadata"
    }

    def __init__(self):
        """Initialize SSRF detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=20)
        self.pattern_matcher = PatternMatcher()

        # Add safe URL patterns
        safe_patterns = [
            r'^https://api\.example\.com/.*',  # Hardcoded safe domain
            r'^https://[a-z0-9-]+\.example\.com/.*',  # Whitelisted subdomain
        ]
        for pattern in safe_patterns:
            self.pattern_matcher.add_negative_pattern(pattern, "Whitelisted domain")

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

        for param in tainted_params:
            taint_sources[param] = ("param", param)

        # Step 2: Propagate taint through string operations
        tainted_vars = set(taint_sources.keys())

        # Track URL construction
        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                parts = operand.split("=", 1)
                if len(parts) == 2:
                    dest = parts[0].strip()
                    src = parts[1].strip()
                    if any(t in src for t in tainted_vars):
                        tainted_vars.add(dest)

        # Step 3: Check HTTP request functions for tainted URLs
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.HTTP_REQUEST_FUNCTIONS or any(http_func in target for http_func in self.HTTP_REQUEST_FUNCTIONS):
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue

                # Check if URL argument is tainted
                url_arg = args[0]  # First arg is usually the URL
                is_tainted = (url_arg in tainted_vars or
                             any(t in url_arg for t in tainted_vars))

                if is_tainted:
                    # Check for URL validation
                    has_validation = self._has_url_validation(disasm, calls, call_addr, url_arg)

                    # Check for dangerous schemes in nearby strings
                    has_dangerous_scheme = self._has_dangerous_scheme(disasm, strings, call_addr)

                    # Check for internal IP patterns
                    targets_internal = self._targets_internal_network(strings, url_arg)

                    # Model in Z3
                    url_str = String(f"{func_name}_{call_addr}_url")
                    solver.add(url_str != "")

                    is_vulnerable = Bool(f"{func_name}_{call_addr}_ssrf")
                    solver.add(is_vulnerable == (not has_validation))

                    source_info = self._find_taint_source(url_arg, taint_sources, tainted_vars)

                    self._add_potential_finding(
                        func_name, call_addr, target, url_arg,
                        source_info[0], source_info[1],
                        has_validation, has_dangerous_scheme,
                        targets_internal
                    )

        # Step 4: Check file access functions (file:// SSRF)
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.FILE_ACCESS_FUNCTIONS:
                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue

                path_arg = args[0]
                is_tainted = (path_arg in tainted_vars or
                             any(t in path_arg for t in tainted_vars))

                if is_tainted:
                    # Check if path construction allows file:// scheme
                    allows_url_scheme = self._allows_url_scheme(disasm, strings, call_addr)

                    if allows_url_scheme:
                        solver.add(Bool(f"{func_name}_{call_addr}_file_ssrf") == True)

                        source_info = self._find_taint_source(path_arg, taint_sources, tainted_vars)

                        self._add_potential_finding(
                            func_name, call_addr, target, path_arg,
                            source_info[0], source_info[1],
                            False, "file://", False
                        )

        # Step 5: Detect cloud metadata access patterns
        for s in strings:
            string_val = s.get("string", "")
            addr = s.get("address", "")

            for metadata_endpoint, description in self.CLOUD_METADATA.items():
                if metadata_endpoint in string_val:
                    # Check if this string is used in HTTP request
                    for call in calls:
                        if call.get("target", "") in self.HTTP_REQUEST_FUNCTIONS:
                            call_addr = call.get("address", "")
                            # Check if close to our string
                            if abs(int(call_addr, 16) - int(addr, 16)) < 100:
                                solver.add(Bool(f"{func_name}_{call_addr}_metadata_ssrf") == True)

                                self._add_potential_finding(
                                    func_name, call_addr, "metadata_access", string_val,
                                    "hardcoded", addr,
                                    False, description, True
                                )

    def _has_url_validation(self, disasm: list, calls: list, request_addr: str, url_arg: str) -> bool:
        """Check if URL is validated before use."""
        request_idx = self._find_addr_index(disasm, request_addr)
        if request_idx == -1:
            return False

        # Look backwards for validation
        for call in calls:
            target = call.get("target", "")
            if target in self.URL_VALIDATION_FUNCTIONS or any(val in target for val in self.URL_VALIDATION_FUNCTIONS):
                val_addr = call.get("address", "")
                val_idx = self._find_addr_index(disasm, val_addr)

                if val_idx != -1 and val_idx < request_idx and (request_idx - val_idx) < 20:
                    # Check if validating our URL
                    val_args = self._get_call_args(disasm, val_addr)
                    if url_arg in str(val_args):
                        return True

        # Look for domain/scheme whitelisting
        for i in range(max(0, request_idx - 15), request_idx):
            instr = disasm[i].get("instruction", "")
            if any(keyword in instr.lower() for keyword in ["whitelist", "allowed", "validate", "check"]):
                return True

        return False

    def _has_dangerous_scheme(self, disasm: list, strings: list, addr: str) -> bool:
        """Check for dangerous URL schemes nearby."""
        for s in strings:
            string_val = s.get("string", "")
            for scheme in self.DANGEROUS_SCHEMES.keys():
                if scheme in string_val.lower():
                    return True
        return False

    def _targets_internal_network(self, strings: list, url_arg: str) -> bool:
        """Check if URL targets internal/private IP ranges."""
        # Check string literals
        for s in strings:
            string_val = s.get("string", "")
            for pattern in self.INTERNAL_IP_PATTERNS:
                if re.search(pattern, string_val):
                    return True

        # Check the URL argument itself if it's a string
        for pattern in self.INTERNAL_IP_PATTERNS:
            if re.search(pattern, url_arg):
                return True

        return False

    def _allows_url_scheme(self, disasm: list, strings: list, addr: str) -> bool:
        """Check if file access function allows URL schemes."""
        # Some file functions support file:// and other schemes
        for s in strings:
            string_val = s.get("string", "")
            if "://" in string_val or "file:" in string_val.lower():
                return True
        return False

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

    def _add_potential_finding(self, func_name, addr, sink, url_arg, source_func,
                               source_addr, has_validation, dangerous_scheme, targets_internal):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((
            func_name, addr, sink, url_arg, source_func,
            source_addr, has_validation, dangerous_scheme, targets_internal
        ))

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, sink, url_arg, source_func, source_addr, has_validation, dangerous_scheme, targets_internal in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Analyze context for dynamic confidence
                    addr_idx = next((i for i, instr in enumerate(disasm)
                                   if instr.get("address") == addr), -1)

                    indicators = []
                    if addr_idx != -1:
                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                        indicators = ctx.get("indicators", [])

                        # SSRF-specific indicators
                        if not has_validation:
                            indicators.append(ConfidenceIndicator.USER_INPUT_DETECTED)
                        if source_func in self.INPUT_SOURCES:
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)
                        if targets_internal:
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    confidence = self.confidence_calc.calculate(indicators)

                    message = f"SSRF in {sink}: URL from {source_func}"
                    if not has_validation:
                        message += " without validation"
                    if dangerous_scheme:
                        message += f" (allows {dangerous_scheme})"
                    if targets_internal:
                        message += " (targets internal network)"

                    message += f" (confidence: {confidence:.2f})"

                    # Severity
                    if targets_internal or dangerous_scheme == "metadata_access":
                        severity = "CRITICAL"
                    elif not has_validation:
                        severity = "HIGH"
                    else:
                        severity = "MEDIUM"

                    finding_key = (func_name, addr, url_arg)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Server-Side Request Forgery (SSRF)",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": "CWE-918",
                            "remediation": self._get_remediation(sink, dangerous_scheme, targets_internal)
                        })
                        reported.add(finding_key)

                del self._potential_findings

        return findings

    def _get_remediation(self, sink: str, dangerous_scheme: str, targets_internal: bool) -> str:
        """Generate remediation guidance."""
        return f"""SSRF Remediation for {sink}:

1. **Implement URL Whitelisting (REQUIRED):**
   ```python
   # Python example
   ALLOWED_DOMAINS = ['api.example.com', 'cdn.example.com']

   parsed = urllib.parse.urlparse(user_url)
   if parsed.hostname not in ALLOWED_DOMAINS:
       raise ValueError("Domain not allowed")
   ```

2. **Validate and Sanitize URLs:**
   - Use URL parsing libraries (not regex)
   - Validate scheme (allow only http/https)
   - Validate domain against whitelist
   - Reject IP addresses (especially private ranges)
   - Reject localhost/127.0.0.1

3. **Deny Internal/Private Networks:**
   ```python
   BLOCKED_IPS = [
       '127.0.0.0/8',      # Localhost
       '10.0.0.0/8',       # Private Class A
       '172.16.0.0/12',    # Private Class B
       '192.168.0.0/16',   # Private Class C
       '169.254.0.0/16',   # Link-local (AWS metadata!)
       '::1/128',          # IPv6 localhost
   ]

   # Check if IP is in blocked ranges
   ```

4. **Network Segmentation:**
   - Place application servers in DMZ
   - Restrict outbound connections from app servers
   - Use network-level firewall rules
   - Monitor outbound traffic

5. **Cloud-Specific Protections:**
   - Block 169.254.169.254 (AWS/GCP/Azure metadata)
   - Use IMDSv2 (AWS) which requires token
   - Implement VPC restrictions
   - Use IAM roles instead of metadata API

6. **Framework Examples:**

   **Python (requests):**
   ```python
   import requests
   from urllib.parse import urlparse

   def safe_fetch(url):
       parsed = urlparse(url)

       # Whitelist check
       if parsed.hostname not in ALLOWED_DOMAINS:
           raise ValueError("Domain not allowed")

       # Scheme check
       if parsed.scheme not in ['http', 'https']:
           raise ValueError("Invalid scheme")

       return requests.get(url, timeout=5)
   ```

   **Java:**
   ```java
   URL url = new URL(userInput);
   String host = url.getHost();

   if (!ALLOWED_HOSTS.contains(host)) {{
       throw new SecurityException("Host not allowed");
   }}
   ```

7. **What NOT to do:**
   - ❌ Trust user input for URLs
   - ❌ Use regex for URL validation
   - ❌ Allow file:// or other dangerous schemes
   - ❌ Expose URLs in error messages
   - ❌ Allow redirects without validation

8. **Testing:**
   - Test with internal IPs (127.0.0.1, 10.0.0.1)
   - Test with cloud metadata (169.254.169.254)
   - Test with dangerous schemes (file://, gopher://)
   - Test with URL encoding/bypasses

**Remember:** Default deny approach - only allow explicitly whitelisted domains!"""
