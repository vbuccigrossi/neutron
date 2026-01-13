"""
Cross-Site Request Forgery (CSRF) Detector

Detects missing CSRF protection including:
- State-changing operations without CSRF tokens
- Missing SameSite cookie attributes
- GET requests performing state changes
- Missing referer/origin validation
- Token reuse and predictable tokens

CWE-352: Cross-Site Request Forgery (CSRF)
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


class CSRFDetector(DetectionModule):
    """Detector for Cross-Site Request Forgery vulnerabilities."""

    # State-changing HTTP methods
    STATE_CHANGING_METHODS = {
        "POST", "PUT", "DELETE", "PATCH"
    }

    # HTTP request handling functions
    REQUEST_HANDLERS = {
        # Generic
        "handle_request", "process_request", "route",
        # Framework-specific
        "doPost", "doPut", "doDelete", "doPatch",
        "handlePost", "handlePut", "handleDelete",
        # Express/Node.js
        "app.post", "router.post", "app.put", "app.delete",
        # Spring
        "@PostMapping", "@PutMapping", "@DeleteMapping",
        # Django
        "post", "put", "delete", "patch",
        # Flask
        "methods=['POST']", "methods=['PUT']", "methods=['DELETE']"
    }

    # State-changing operations
    STATE_CHANGING_OPS = {
        # Data modification
        "update", "delete", "modify", "insert", "create",
        "save", "remove", "destroy", "edit",
        # User actions
        "change_password", "update_email", "delete_account",
        "transfer_funds", "make_payment", "purchase",
        # Admin actions
        "grant_access", "revoke_access", "promote_user",
        "change_settings", "modify_permissions"
    }

    # CSRF token validation functions
    CSRF_VALIDATION_FUNCTIONS = {
        "verify_csrf", "check_csrf", "validate_csrf",
        "csrf_protect", "verify_token", "check_token",
        "validateCsrfToken", "verifyCsrfToken",
        "csrfProtect", "csrf.verify"
    }

    # Cookie setting functions
    COOKIE_SET_FUNCTIONS = {
        "set_cookie", "setCookie", "addCookie",
        "setHeader", "set-cookie", "Cookie.set"
    }

    # SameSite attribute patterns
    SAMESITE_PATTERNS = [
        r"SameSite\s*=\s*Strict",
        r"SameSite\s*=\s*Lax",
        r"sameSite:\s*['\"]Strict['\"]",
        r"sameSite:\s*['\"]Lax['\"]"
    ]

    # Referer/Origin validation functions
    ORIGIN_VALIDATION = {
        "check_referer", "verify_referer", "validate_referer",
        "check_origin", "verify_origin", "validate_origin",
        "checkReferer", "verifyOrigin"
    }

    # Token generation patterns (weak if predictable)
    WEAK_TOKEN_PATTERNS = [
        r"rand\(",
        r"Math\.random\(",
        r"time\(",
        r"microtime\(",
        r"timestamp",
        r"session_id\(\)"  # Session ID alone is not sufficient
    ]

    # Secure token generation
    SECURE_TOKEN_FUNCTIONS = {
        "random_bytes", "openssl_random_pseudo_bytes",
        "RAND_bytes", "SecureRandom", "crypto.randomBytes",
        "secrets.token_bytes", "os.urandom"
    }

    def __init__(self):
        """Initialize CSRF detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.65)
        self.context_analyzer = ContextAnalyzer(window_size=35)
        self.pattern_matcher = PatternMatcher()

        # Add weak token patterns
        for pattern in self.WEAK_TOKEN_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Weak token generation")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for CSRF detection.

        Phase 1: Identify potential CSRF vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: State-changing operations without CSRF protection
        self._detect_missing_csrf_protection(solver, disasm, calls, strings)

        # Check 2: GET requests performing state changes
        self._detect_state_change_via_get(solver, disasm, calls, strings)

        # Check 3: Missing SameSite cookie attribute
        self._detect_missing_samesite(solver, disasm, calls, strings)

        # Check 4: Missing origin/referer validation
        self._detect_missing_origin_check(solver, disasm, calls, strings)

        # Check 5: Weak or predictable CSRF tokens
        self._detect_weak_csrf_tokens(solver, disasm, calls, strings)

    def _detect_missing_csrf_protection(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect state-changing operations without CSRF token validation."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a request handler
            is_request_handler = any(handler in target
                                   for handler in self.REQUEST_HANDLERS)

            # Also check strings for HTTP method decorators
            if not is_request_handler:
                for string in strings:
                    if any(method in string.upper()
                          for method in self.STATE_CHANGING_METHODS):
                        is_request_handler = True
                        break

            if not is_request_handler:
                continue

            # Check if this handler performs state-changing operations
            has_state_change = any(op in target.lower()
                                 for op in self.STATE_CHANGING_OPS)

            if not has_state_change:
                # Look ahead for state-changing operations
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call_addr), -1)

                if call_idx != -1:
                    lookforward = 50
                    for j in range(call_idx + 1, min(call_idx + lookforward, len(disasm))):
                        instr = disasm[j]
                        if instr.get("address") in call_map:
                            next_call = call_map[instr.get("address")]
                            next_target = next_call.get("target", "")

                            if any(op in next_target.lower()
                                  for op in self.STATE_CHANGING_OPS):
                                has_state_change = True
                                break

            if not has_state_change:
                continue

            # Look for CSRF validation
            has_csrf_check = False
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx != -1:
                lookforward = 40
                for j in range(call_idx + 1, min(call_idx + lookforward, len(disasm))):
                    instr = disasm[j]
                    if instr.get("address") in call_map:
                        next_call = call_map[instr.get("address")]
                        next_target = next_call.get("target", "")

                        if any(csrf_func in next_target.lower()
                              for csrf_func in self.CSRF_VALIDATION_FUNCTIONS):
                            has_csrf_check = True
                            break

                # Also check strings for CSRF token references
                for string in strings:
                    if "csrf" in string.lower() and "token" in string.lower():
                        has_csrf_check = True
                        break

            if not has_csrf_check:
                vuln_var = Bool(f"csrf_missing_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing CSRF protection at {call_addr:#x}")

    def _detect_state_change_via_get(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect state-changing operations via GET requests."""
        # Look for GET handlers that perform state changes
        for string in strings:
            string_upper = string.upper()

            # Check if this is a GET route
            is_get_route = "GET" in string_upper or "@GETMAPPING" in string_upper

            if not is_get_route:
                continue

            # Check if route suggests state change
            state_change_keywords = [
                "delete", "remove", "update", "modify",
                "create", "add", "save", "edit",
                "transfer", "payment", "purchase"
            ]

            has_state_change = any(kw in string.lower()
                                 for kw in state_change_keywords)

            if has_state_change:
                vuln_var = Bool(f"csrf_get_state_change_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"State change via GET: {string[:50]}")

    def _detect_missing_samesite(self, solver, disasm: List[Dict],
                                calls: List[Dict], strings: List[str]) -> None:
        """Detect cookies set without SameSite attribute."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a cookie-setting function
            is_cookie_set = any(cookie_func in target
                              for cookie_func in self.COOKIE_SET_FUNCTIONS)

            if not is_cookie_set:
                continue

            # Look for SameSite attribute in nearby strings
            has_samesite = False

            # Check strings for SameSite attribute
            for string in strings:
                if any(re.search(pattern, string)
                      for pattern in self.SAMESITE_PATTERNS):
                    has_samesite = True
                    break

            # Also look in disassembly around the call
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx != -1 and not has_samesite:
                lookback = 10
                lookforward = 10

                for j in range(max(0, call_idx - lookback),
                             min(call_idx + lookforward, len(disasm))):
                    operands = disasm[j].get("operands", "")
                    if "samesite" in operands.lower():
                        has_samesite = True
                        break

            if not has_samesite:
                vuln_var = Bool(f"csrf_missing_samesite_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Cookie without SameSite at {call_addr:#x}")

    def _detect_missing_origin_check(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect missing referer/origin validation."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a state-changing request handler
            is_state_change = any(op in target.lower()
                                for op in self.STATE_CHANGING_OPS)

            if not is_state_change:
                continue

            # Look for origin/referer validation
            has_origin_check = False

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx != -1:
                lookback = 30
                for j in range(max(0, call_idx - lookback), call_idx):
                    instr = disasm[j]
                    if instr.get("address") in call_map:
                        prev_call = call_map[instr.get("address")]
                        prev_target = prev_call.get("target", "")

                        if any(origin_func in prev_target.lower()
                              for origin_func in self.ORIGIN_VALIDATION):
                            has_origin_check = True
                            break

                # Check strings for referer/origin references
                if not has_origin_check:
                    for string in strings:
                        string_lower = string.lower()
                        if ("referer" in string_lower or "origin" in string_lower) and \
                           ("check" in string_lower or "verify" in string_lower):
                            has_origin_check = True
                            break

            # Missing origin check is lower severity if CSRF token is present
            # So we only flag if no other CSRF protection exists
            has_csrf_token = any("csrf" in s.lower() for s in strings)

            if not has_origin_check and not has_csrf_token:
                vuln_var = Bool(f"csrf_missing_origin_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing origin validation at {call_addr:#x}")

    def _detect_weak_csrf_tokens(self, solver, disasm: List[Dict],
                                calls: List[Dict], strings: List[str]) -> None:
        """Detect weak or predictable CSRF token generation."""
        call_map = {call["address"]: call for call in calls}

        # Look for token generation that might be CSRF tokens
        for string in strings:
            if "csrf" in string.lower() or "token" in string.lower():
                # Check for weak random number generation
                matches = self.pattern_matcher.match(string)
                if matches:
                    vuln_var = Bool(f"csrf_weak_token_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Weak CSRF token generation: {string[:50]}")

        # Check function calls for weak token generation
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Look for token-related functions
            if "token" not in target.lower() and "csrf" not in target.lower():
                continue

            # Check if using weak random
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            uses_weak_random = False
            uses_secure_random = False

            lookforward = 20
            for j in range(call_idx, min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                if instr.get("address") in call_map:
                    next_call = call_map[instr.get("address")]
                    next_target = next_call.get("target", "")

                    # Check for weak random
                    if "rand" in next_target.lower() and \
                       not any(secure in next_target for secure in self.SECURE_TOKEN_FUNCTIONS):
                        uses_weak_random = True

                    # Check for secure random
                    if any(secure in next_target
                          for secure in self.SECURE_TOKEN_FUNCTIONS):
                        uses_secure_random = True

            if uses_weak_random and not uses_secure_random:
                vuln_var = Bool(f"csrf_predictable_token_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Predictable CSRF token at {call_addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for CSRF vulnerabilities.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "csrf_missing_" in decl_str:
                findings.extend(self._create_missing_csrf_finding(
                    decl_str, disasm, calls, strings))

            elif "csrf_get_state_change_" in decl_str:
                findings.extend(self._create_get_state_change_finding(
                    decl_str, strings))

            elif "csrf_missing_samesite_" in decl_str:
                findings.extend(self._create_missing_samesite_finding(
                    decl_str, disasm, calls))

            elif "csrf_missing_origin_" in decl_str:
                findings.extend(self._create_missing_origin_finding(
                    decl_str, disasm, calls))

            elif "csrf_weak_token_" in decl_str or "csrf_predictable_token_" in decl_str:
                findings.extend(self._create_weak_token_finding(
                    decl_str, disasm, calls, strings))

        return findings

    def _create_missing_csrf_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for missing CSRF protection."""
        findings = []

        match = re.search(r"csrf_missing_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        indicators = [ConfidenceIndicator.TAINT_CONFIRMED]

        # Higher confidence for critical operations
        critical_ops = ["delete", "transfer", "payment", "admin"]
        if any(op in target.lower() for op in critical_ops):
            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

        confidence = self.confidence_calc.calculate(indicators)

        findings.append({
            "type": "csrf",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr if call else None,
            "description": f"State-changing operation without CSRF protection",
            "cwe": "CWE-352",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing CSRF protection",
                "function": target,
                "issue": "No CSRF token validation for state-changing operation"
            },
            "remediation": self._get_remediation("missing_csrf")
        })

        return findings

    def _create_get_state_change_finding(self, decl_str: str,
                                        strings: List[str]) -> List[Dict]:
        """Create finding for state change via GET."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED,
                    ConfidenceIndicator.MULTIPLE_INDICATORS
                ])

                findings.append({
                    "type": "csrf",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "State-changing operation via GET request",
                    "cwe": "CWE-352",
                    "owasp": "A01:2021",
                    "details": {
                        "vulnerability": "State change via GET",
                        "route": string[:100],
                        "issue": "GET requests should be idempotent and not change state"
                    },
                    "remediation": self._get_remediation("get_state_change")
                })
                break

        return findings

    def _create_missing_samesite_finding(self, decl_str: str, disasm: List[Dict],
                                        calls: List[Dict]) -> List[Dict]:
        """Create finding for missing SameSite attribute."""
        findings = []

        match = re.search(r"csrf_missing_samesite_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT  # Missing protection
        ])

        findings.append({
            "type": "csrf",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Cookie set without SameSite attribute",
            "cwe": "CWE-352",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing SameSite attribute",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Cookies without SameSite are vulnerable to CSRF"
            },
            "remediation": self._get_remediation("samesite")
        })

        return findings

    def _create_missing_origin_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for missing origin validation."""
        findings = []

        match = re.search(r"csrf_missing_origin_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "csrf",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Missing origin/referer validation",
            "cwe": "CWE-352",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing origin validation",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "No verification of request origin"
            },
            "remediation": self._get_remediation("origin")
        })

        return findings

    def _create_weak_token_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for weak CSRF token."""
        findings = []

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED
        ])

        if "csrf_weak_token_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    findings.append({
                        "type": "csrf",
                        "severity": "MEDIUM",
                        "confidence": confidence,
                        "description": "Weak CSRF token generation detected",
                        "cwe": "CWE-352",
                        "owasp": "A01:2021",
                        "details": {
                            "vulnerability": "Weak token generation",
                            "pattern": string[:100],
                            "issue": "CSRF token may be predictable"
                        },
                        "remediation": self._get_remediation("weak_token")
                    })
                    break

        elif "csrf_predictable_token_" in decl_str:
            match = re.search(r"csrf_predictable_token_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                findings.append({
                    "type": "csrf",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "address": addr,
                    "description": "CSRF token uses weak random number generator",
                    "cwe": "CWE-352",
                    "owasp": "A01:2021",
                    "details": {
                        "vulnerability": "Predictable token",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "Token generation uses weak randomness"
                    },
                    "remediation": self._get_remediation("weak_token")
                })

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "missing_csrf": {
                "summary": "Implement CSRF token validation",
                "steps": [
                    "1. Generate unique CSRF token per session/request",
                    "2. Include token in all state-changing forms/requests",
                    "3. Validate token on server before processing",
                    "4. Reject requests with missing or invalid tokens"
                ],
                "code_example": """
// BAD: No CSRF protection
@PostMapping("/transfer")
public void transferFunds(@RequestParam int amount) {
    bankService.transfer(amount);
}

// GOOD: CSRF token validation (Spring)
@PostMapping("/transfer")
public void transferFunds(@RequestParam int amount,
                         CsrfToken csrfToken) {
    // Framework automatically validates token
    bankService.transfer(amount);
}

// GOOD: Manual CSRF validation
@PostMapping("/transfer")
public void transferFunds(@RequestParam int amount,
                         @RequestHeader("X-CSRF-Token") String token,
                         HttpSession session) {
    String expectedToken = (String) session.getAttribute("csrf_token");
    if (!token.equals(expectedToken)) {
        throw new ForbiddenException("Invalid CSRF token");
    }
    bankService.transfer(amount);
}

// Frontend: Include token in forms
<form method="POST" action="/transfer">
    <input type="hidden" name="csrf_token" value="${csrfToken}">
    <input type="number" name="amount">
    <button type="submit">Transfer</button>
</form>

// Frontend: Include token in AJAX
fetch('/transfer', {
    method: 'POST',
    headers: {
        'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content
    },
    body: JSON.stringify({ amount: 100 })
});
"""
            },
            "get_state_change": {
                "summary": "Use POST for state-changing operations",
                "steps": [
                    "1. Never use GET for operations that change state",
                    "2. Use POST, PUT, or DELETE for modifications",
                    "3. Implement CSRF protection for these methods",
                    "4. Ensure GET requests are idempotent"
                ],
                "code_example": """
// BAD: State change via GET
@GetMapping("/delete-account")
public void deleteAccount(@RequestParam int userId) {
    userService.delete(userId);  // Can be triggered by <img> tag!
}

// GOOD: Use POST for state changes
@PostMapping("/delete-account")
public void deleteAccount(@RequestParam int userId,
                         CsrfToken csrfToken) {
    userService.delete(userId);
}

// Attack example that works with GET:
// <img src="https://example.com/delete-account?userId=123">

// This attack FAILS with POST because:
// 1. <img> tags only make GET requests
// 2. POST requires explicit form submission or AJAX
// 3. CSRF token prevents cross-origin requests
"""
            },
            "samesite": {
                "summary": "Add SameSite attribute to cookies",
                "steps": [
                    "1. Set SameSite=Strict for sensitive cookies",
                    "2. Use SameSite=Lax for general session cookies",
                    "3. Combine with other CSRF protections",
                    "4. Ensure cookies are also Secure and HttpOnly"
                ],
                "code_example": """
// BAD: No SameSite attribute
response.addCookie(new Cookie("session", sessionId));

// GOOD: SameSite=Strict (blocks all cross-site requests)
Cookie cookie = new Cookie("session", sessionId);
cookie.setSecure(true);
cookie.setHttpOnly(true);
cookie.setAttribute("SameSite", "Strict");
response.addCookie(cookie);

// GOOD: SameSite=Lax (allows top-level navigation)
Cookie cookie = new Cookie("session", sessionId);
cookie.setSecure(true);
cookie.setHttpOnly(true);
cookie.setAttribute("SameSite", "Lax");
response.addCookie(cookie);

// JavaScript:
document.cookie = "session=" + sessionId +
                 "; SameSite=Strict; Secure; HttpOnly";

// PHP:
setcookie("session", $session_id, [
    'samesite' => 'Strict',
    'secure' => true,
    'httponly' => true
]);
"""
            },
            "origin": {
                "summary": "Validate Origin and Referer headers",
                "steps": [
                    "1. Check Origin header for AJAX requests",
                    "2. Fall back to Referer header if Origin missing",
                    "3. Whitelist allowed origins",
                    "4. Combine with CSRF tokens for defense in depth"
                ],
                "code_example": """
// GOOD: Origin validation
@PostMapping("/api/transfer")
public void transfer(@RequestHeader("Origin") String origin,
                    @RequestParam int amount) {
    List<String> allowedOrigins = Arrays.asList(
        "https://example.com",
        "https://app.example.com"
    );

    if (!allowedOrigins.contains(origin)) {
        throw new ForbiddenException("Invalid origin");
    }

    bankService.transfer(amount);
}

// GOOD: Referer validation
public boolean validateReferer(HttpServletRequest request) {
    String referer = request.getHeader("Referer");
    if (referer == null) {
        return false;  // Reject if missing
    }

    try {
        URL url = new URL(referer);
        return "example.com".equals(url.getHost());
    } catch (MalformedURLException e) {
        return false;
    }
}
"""
            },
            "weak_token": {
                "summary": "Use cryptographically secure token generation",
                "steps": [
                    "1. Use secure random number generator",
                    "2. Generate sufficient entropy (128+ bits)",
                    "3. Make tokens unpredictable",
                    "4. Regenerate tokens periodically"
                ],
                "code_example": """
// BAD: Weak random
String csrfToken = String.valueOf(Math.random());  // Predictable!

// BAD: Timestamp-based
String csrfToken = String.valueOf(System.currentTimeMillis());  // Predictable!

// GOOD: Cryptographically secure (Java)
SecureRandom random = new SecureRandom();
byte[] tokenBytes = new byte[32];
random.nextBytes(tokenBytes);
String csrfToken = Base64.getEncoder().encodeToString(tokenBytes);

// GOOD: Python
import secrets
csrf_token = secrets.token_urlsafe(32)

// GOOD: Node.js
const crypto = require('crypto');
const csrfToken = crypto.randomBytes(32).toString('base64');

// GOOD: PHP
$csrfToken = bin2hex(random_bytes(32));
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement CSRF protection",
            "steps": [
                "1. Use CSRF tokens for state-changing operations",
                "2. Set SameSite attribute on cookies",
                "3. Validate Origin/Referer headers",
                "4. Use POST for state changes, not GET"
            ]
        })
