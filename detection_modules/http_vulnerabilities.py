"""
HTTP Vulnerabilities Detector

Detects HTTP-specific vulnerabilities including:
- HTTP Response Splitting
- Open Redirect
- CRLF Injection
- Header Injection
- Unvalidated Redirects

CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers
CWE-601: URL Redirection to Untrusted Site ('Open Redirect')
OWASP Top 10: A01:2021 - Broken Access Control
"""

import logging
import re
from typing import Dict, List, Any, Optional, Set, Tuple
from z3 import *

from helpers.confidence import ConfidenceCalculator, ConfidenceIndicator
from helpers.context import ContextAnalyzer
from helpers.pattern import PatternMatcher
from .base_detector import DetectionModule

logger = logging.getLogger(__name__)


class HTTPVulnerabilitiesDetector(DetectionModule):
    """Detector for HTTP-specific vulnerabilities."""

    # Header setting functions
    HEADER_FUNCTIONS = {
        "setHeader", "addHeader", "header", "set_header",
        "response.setHeader", "res.setHeader", "res.set",
        "HttpServletResponse.setHeader", "header.set"
    }

    # Redirect functions
    REDIRECT_FUNCTIONS = {
        "redirect", "sendRedirect", "res.redirect",
        "response.redirect", "Response.redirect",
        "header('Location')", "setHeader('Location')"
    }

    # Input sources
    INPUT_SOURCES = {
        "req.query", "req.params", "req.body", "request.query",
        "request.params", "$_GET", "$_POST", "getParameter"
    }

    # CRLF patterns
    CRLF_PATTERNS = [
        r"\\r\\n", r"\\n", r"\\r",
        r"%0d%0a", r"%0a", r"%0d",
        r"\r\n", r"\n\r"
    ]

    # URL validation functions
    URL_VALIDATION_FUNCTIONS = {
        "isValidUrl", "validateUrl", "URL.parse",
        "urlparse", "new URL", "checkUrl"
    }

    # Safe domain patterns
    SAFE_DOMAIN_PATTERNS = [
        r"^/",  # Relative URLs
        r"^https?://[a-z0-9-]+\.example\.com"  # Whitelisted domain
    ]

    def __init__(self):
        """Initialize HTTP vulnerabilities detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=25)
        self.pattern_matcher = PatternMatcher()

        for pattern in self.CRLF_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "CRLF injection")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """Gather constraints for HTTP vulnerability detection."""
        if not disasm or not calls:
            return

        self._detect_response_splitting(solver, disasm, calls, strings)
        self._detect_open_redirect(solver, disasm, calls, strings)
        self._detect_crlf_patterns(solver, strings)

    def _detect_response_splitting(self, solver, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> None:
        """Detect HTTP response splitting."""
        call_map = {call["address"]: call for call in calls}
        tainted_vars = set()

        # Track user input
        for call in calls:
            target = call.get("target", "")
            if any(source in target for source in self.INPUT_SOURCES):
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call.get("address")), -1)
                if call_idx != -1 and call_idx + 1 < len(disasm):
                    next_instr = disasm[call_idx + 1]
                    if next_instr.get("mnemonic") in ["mov", "str"]:
                        operands = next_instr.get("operands", "")
                        if operands:
                            tainted_vars.add(operands.split(",")[0].strip())

        # Check header functions
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_header = any(func in target for func in self.HEADER_FUNCTIONS)
            if not is_header:
                continue

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            uses_tainted = False
            has_validation = False
            lookback = 20

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "")

                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True

                # Check for CRLF filtering
                if "replace" in operands.lower() or "strip" in operands.lower():
                    has_validation = True

            if uses_tainted and not has_validation:
                vuln_var = Bool(f"http_response_split_{call_addr:x}")
                solver.add(vuln_var == True)

    def _detect_open_redirect(self, solver, disasm: List[Dict],
                              calls: List[Dict], strings: List[str]) -> None:
        """Detect open redirect vulnerabilities."""
        call_map = {call["address"]: call for call in calls}
        tainted_vars = set()

        # Track user input
        for call in calls:
            target = call.get("target", "")
            if any(source in target for source in self.INPUT_SOURCES):
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call.get("address")), -1)
                if call_idx != -1 and call_idx + 1 < len(disasm):
                    next_instr = disasm[call_idx + 1]
                    if next_instr.get("mnemonic") in ["mov", "str"]:
                        operands = next_instr.get("operands", "")
                        if operands:
                            tainted_vars.add(operands.split(",")[0].strip())

        # Check redirect functions
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_redirect = any(func in target for func in self.REDIRECT_FUNCTIONS)
            if not is_redirect:
                continue

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            uses_tainted = False
            has_validation = False
            lookback = 25

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")
                operands = instr.get("operands", "")

                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True

                # Check for URL validation
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(valid in prev_target for valid in self.URL_VALIDATION_FUNCTIONS):
                        has_validation = True

            if uses_tainted and not has_validation:
                vuln_var = Bool(f"http_open_redirect_{call_addr:x}")
                solver.add(vuln_var == True)

    def _detect_crlf_patterns(self, solver, strings: List[str]) -> None:
        """Detect CRLF injection patterns."""
        for string in strings:
            matches = self.pattern_matcher.match(string)
            if matches:
                vuln_var = Bool(f"http_crlf_pattern_{hash(string)}")
                solver.add(vuln_var == True)

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """Check feasibility and generate findings."""
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "http_response_split_" in decl_str:
                findings.extend(self._create_response_split_finding(decl_str, disasm, calls))
            elif "http_open_redirect_" in decl_str:
                findings.extend(self._create_open_redirect_finding(decl_str, disasm, calls))
            elif "http_crlf_pattern_" in decl_str:
                findings.extend(self._create_crlf_pattern_finding(decl_str, strings))

        return findings

    def _create_response_split_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for response splitting."""
        findings = []
        match = re.search(r"http_response_split_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "http_vulnerability",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"HTTP response splitting in '{call.get('target', 'unknown') if call else 'unknown'}'",
            "cwe": "CWE-113",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "HTTP response splitting",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "User input in HTTP header without CRLF filtering"
            },
            "remediation": self._get_remediation("response_splitting")
        })

        return findings

    def _create_open_redirect_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for open redirect."""
        findings = []
        match = re.search(r"http_open_redirect_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "http_vulnerability",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": f"Open redirect in '{call.get('target', 'unknown') if call else 'unknown'}'",
            "cwe": "CWE-601",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Open redirect",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Redirect to user-controlled URL without validation"
            },
            "remediation": self._get_remediation("open_redirect")
        })

        return findings

    def _create_crlf_pattern_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for CRLF pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "http_vulnerability",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "CRLF injection pattern detected",
                    "cwe": "CWE-113",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "CRLF injection",
                        "pattern": string[:100],
                        "issue": "String contains CRLF sequences"
                    },
                    "remediation": self._get_remediation("crlf")
                })
                break

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance."""
        remediation = {
            "response_splitting": {
                "summary": "Filter CRLF sequences from HTTP headers",
                "steps": [
                    "1. Remove \\r and \\n from user input",
                    "2. Use framework header functions (auto-encode)",
                    "3. Validate header values",
                    "4. Use whitelist for allowed characters"
                ],
                "code_example": """
// BAD: User input in header
const userAgent = req.query.ua;
res.setHeader('User-Agent', userAgent);  // Injection!

// Attack: ?ua=Evil%0d%0aSet-Cookie: admin=true

// GOOD: Filter CRLF
function sanitizeHeader(value) {
    return value.replace(/[\\r\\n]/g, '');
}

const userAgent = sanitizeHeader(req.query.ua);
res.setHeader('User-Agent', userAgent);

// BETTER: Use framework methods (auto-encode)
res.set('User-Agent', req.query.ua);  // Express auto-sanitizes

// BEST: Avoid user input in headers
// Or whitelist allowed values
const allowedAgents = ['Chrome', 'Firefox', 'Safari'];
if (allowedAgents.includes(req.query.ua)) {
    res.setHeader('User-Agent', req.query.ua);
}
"""
            },
            "open_redirect": {
                "summary": "Validate redirect URLs against whitelist",
                "steps": [
                    "1. Whitelist allowed redirect domains",
                    "2. Use relative URLs only",
                    "3. Validate URL format",
                    "4. Reject external redirects"
                ],
                "code_example": """
// BAD: User-controlled redirect
const redirectUrl = req.query.next;
res.redirect(redirectUrl);  // Phishing!

// Attack: ?next=http://evil.com/phish

// GOOD: Whitelist domains
const allowedDomains = ['example.com', 'app.example.com'];

function isAllowedUrl(url) {
    try {
        const parsed = new URL(url, 'https://example.com');

        // Only allow HTTPS
        if (parsed.protocol !== 'https:') return false;

        // Check domain whitelist
        return allowedDomains.includes(parsed.hostname);
    } catch (e) {
        return false;
    }
}

const redirectUrl = req.query.next;
if (isAllowedUrl(redirectUrl)) {
    res.redirect(redirectUrl);
} else {
    res.redirect('/');  // Default safe redirect
}

// BETTER: Use relative URLs only
function isRelativeUrl(url) {
    return url.startsWith('/') && !url.startsWith('//');
}

const redirectUrl = req.query.next;
if (isRelativeUrl(redirectUrl)) {
    res.redirect(redirectUrl);
} else {
    res.redirect('/');
}

// BEST: Use indirect references
const redirectMap = {
    'profile': '/user/profile',
    'settings': '/user/settings',
    'home': '/'
};

const redirectKey = req.query.next;
const redirectUrl = redirectMap[redirectKey] || '/';
res.redirect(redirectUrl);
"""
            },
            "crlf": {
                "summary": "Remove CRLF sequences from all HTTP outputs",
                "steps": [
                    "1. Strip \\r\\n from all user input",
                    "2. Encode special characters",
                    "3. Use framework functions",
                    "4. Validate output format"
                ],
                "code_example": """
// CRLF sanitization
function removeCRLF(input) {
    return input
        .replace(/\\r/g, '')
        .replace(/\\n/g, '')
        .replace(/%0d/gi, '')
        .replace(/%0a/gi, '');
}

const cleanInput = removeCRLF(userInput);
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Validate all HTTP inputs and outputs",
            "steps": [
                "1. Filter CRLF sequences",
                "2. Validate URLs",
                "3. Use framework functions",
                "4. Whitelist allowed values"
            ]
        })
