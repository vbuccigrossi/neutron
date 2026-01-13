"""
Authentication Bypass Detector

Detects potential authentication bypass vulnerabilities including:
- Missing authentication checks before sensitive operations
- Always-true authentication conditions
- Hardcoded bypass credentials
- Authentication state manipulation
- Logic flaws in authentication flows

CWE-287: Improper Authentication
OWASP Top 10: A07:2021 - Identification and Authentication Failures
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


class AuthenticationBypassDetector(DetectionModule):
    """Detector for authentication bypass vulnerabilities."""

    # Authentication check functions
    AUTH_CHECK_FUNCTIONS = {
        # Generic
        "authenticate", "check_auth", "verify_auth", "is_authenticated",
        "require_auth", "validate_user", "check_login", "verify_login",
        # Framework specific
        "isLoggedIn", "checkAuth", "requireAuth", "ensureAuth",
        "verifyToken", "validateToken", "checkPermission",
        # Database
        "verify_password", "check_password", "password_verify",
        "bcrypt_compare", "crypt_compare",
        # Session
        "session_check", "get_session", "validate_session",
        # JWT
        "verify_jwt", "decode_jwt", "validate_jwt"
    }

    # Sensitive operations requiring authentication
    SENSITIVE_OPERATIONS = {
        # Financial
        "transfer_funds", "make_payment", "process_payment",
        "withdraw", "deposit", "charge_card",
        # Data modification
        "delete_user", "update_password", "change_email",
        "modify_permissions", "grant_access", "revoke_access",
        # Administrative
        "create_admin", "delete_account", "reset_password",
        "execute_command", "run_query", "modify_settings",
        # File operations
        "delete_file", "write_file", "upload_file"
    }

    # Bypass credential patterns (hardcoded)
    BYPASS_PATTERNS = [
        # Backdoor usernames
        r"admin.*debug", r"test.*admin", r"backdoor",
        r"superuser", r"root.*access",
        # Backdoor passwords
        r"password.*=.*['\"]admin['\"]",
        r"password.*=.*['\"]1234['\"]",
        r"password.*=.*['\"]debug['\"]",
        r"password.*=.*['\"]test['\"]",
        # Bypass flags
        r"bypass.*auth", r"skip.*auth", r"disable.*auth",
        r"debug.*login", r"allow.*all"
    ]

    # Always-true condition patterns
    ALWAYS_TRUE_PATTERNS = [
        r"if\s*\(\s*true\s*\)",
        r"if\s*\(\s*1\s*\)",
        r"while\s*\(\s*true\s*\)",
        r"if.*==.*\|\|.*true",
        r"if.*\|\|.*1\s*==\s*1"
    ]

    # Authentication state variables
    AUTH_STATE_VARS = {
        "is_authenticated", "authenticated", "logged_in",
        "auth_status", "user_authenticated", "session_valid",
        "is_admin", "is_authorized", "has_permission"
    }

    # Comparison operations
    COMPARISON_OPS = {
        "cmp", "strcmp", "strncmp", "memcmp",
        "==", "!=", "equals", "compare"
    }

    def __init__(self):
        """Initialize authentication bypass detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=25)
        self.pattern_matcher = PatternMatcher()

        # Add bypass patterns
        for pattern in self.BYPASS_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Potential bypass credential")

        for pattern in self.ALWAYS_TRUE_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Always-true condition")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for authentication bypass detection.

        Phase 1: Identify potential authentication bypass locations.
        """
        if not disasm or not calls:
            return

        # Check 1: Sensitive operations without prior auth checks
        self._detect_missing_auth_checks(solver, disasm, calls)

        # Check 2: Always-true authentication conditions
        self._detect_always_true_conditions(solver, disasm, strings)

        # Check 3: Hardcoded bypass credentials
        self._detect_bypass_credentials(solver, disasm, strings)

        # Check 4: Authentication state manipulation
        self._detect_auth_state_manipulation(solver, disasm, calls)

        # Check 5: Logic flaws in authentication flow
        self._detect_auth_logic_flaws(solver, disasm, calls, graph)

    def _detect_missing_auth_checks(self, solver, disasm: List[Dict],
                                    calls: List[Dict]) -> None:
        """Detect sensitive operations without prior authentication checks."""
        # Build map of call addresses
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a sensitive operation
            is_sensitive = any(sensitive in target.lower()
                             for sensitive in self.SENSITIVE_OPERATIONS)

            if not is_sensitive:
                continue

            # Look back for authentication checks
            has_auth_check = False
            lookback_range = 50  # Instructions to look back

            # Find instruction index for this call
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Check previous instructions for auth checks
            start_idx = max(0, call_idx - lookback_range)
            for j in range(start_idx, call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                # Check if there's an auth check call
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(auth_func in prev_target.lower()
                          for auth_func in self.AUTH_CHECK_FUNCTIONS):
                        has_auth_check = True
                        break

                # Check for auth state variable checks
                mnemonic = instr.get("mnemonic", "")
                if mnemonic in ["test", "cmp", "je", "jne", "jz", "jnz"]:
                    operands = instr.get("operands", "")
                    if any(auth_var in operands.lower()
                          for auth_var in self.AUTH_STATE_VARS):
                        has_auth_check = True
                        break

            if not has_auth_check:
                # Create constraint for missing auth check
                vuln_var = Bool(f"auth_bypass_missing_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing auth check before {target} at {call_addr:#x}")

    def _detect_always_true_conditions(self, solver, disasm: List[Dict],
                                       strings: List[str]) -> None:
        """Detect always-true conditions in authentication logic."""
        # Check string literals
        for string in strings:
            for pattern in self.ALWAYS_TRUE_PATTERNS:
                if re.search(pattern, string, re.IGNORECASE):
                    # Found always-true pattern
                    vuln_var = Bool(f"auth_bypass_always_true_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Always-true condition found: {string[:50]}")

        # Check assembly for comparison patterns
        for i in range(len(disasm) - 2):
            instr1 = disasm[i]
            instr2 = disasm[i + 1]

            # Look for: cmp reg, reg; je/jne (comparing register with itself)
            if instr1.get("mnemonic") == "cmp":
                operands = instr1.get("operands", "").split(",")
                if len(operands) == 2:
                    op1, op2 = operands[0].strip(), operands[1].strip()

                    # Same register comparison
                    if op1 == op2:
                        addr = instr1.get("address")
                        vuln_var = Bool(f"auth_bypass_self_cmp_{addr:x}")
                        solver.add(vuln_var == True)
                        logger.debug(f"Self-comparison at {addr:#x}: {op1} == {op2}")

            # Look for: xor reg, reg; test reg, reg (always zero)
            if instr1.get("mnemonic") == "xor" and instr2.get("mnemonic") == "test":
                operands1 = instr1.get("operands", "").split(",")
                operands2 = instr2.get("operands", "").split(",")

                if len(operands1) == 2 and len(operands2) == 2:
                    if operands1[0].strip() == operands1[1].strip():
                        # xor reg, reg makes it zero
                        addr = instr1.get("address")
                        vuln_var = Bool(f"auth_bypass_xor_zero_{addr:x}")
                        solver.add(vuln_var == True)

    def _detect_bypass_credentials(self, solver, disasm: List[Dict],
                                   strings: List[str]) -> None:
        """Detect hardcoded bypass credentials."""
        for string in strings:
            string_lower = string.lower()

            # Check bypass patterns
            matches = self.pattern_matcher.match(string)
            if matches:
                vuln_var = Bool(f"auth_bypass_hardcoded_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"Bypass credential found: {string[:50]}")
                continue

            # Check for suspicious combinations
            suspicious_keywords = ["admin", "root", "debug", "test"]
            credential_keywords = ["password", "passwd", "pwd", "secret", "key"]

            has_suspicious = any(kw in string_lower for kw in suspicious_keywords)
            has_credential = any(kw in string_lower for kw in credential_keywords)

            if has_suspicious and has_credential:
                vuln_var = Bool(f"auth_bypass_suspicious_{hash(string)}")
                solver.add(vuln_var == True)

    def _detect_auth_state_manipulation(self, solver, disasm: List[Dict],
                                        calls: List[Dict]) -> None:
        """Detect potential authentication state manipulation."""
        for i, instr in enumerate(disasm):
            mnemonic = instr.get("mnemonic", "")
            operands = instr.get("operands", "")
            addr = instr.get("address")

            # Look for direct writes to auth state variables
            if mnemonic in ["mov", "movl", "movq", "str", "strb"]:
                operands_lower = operands.lower()

                # Check if writing to auth state variable
                for auth_var in self.AUTH_STATE_VARS:
                    if auth_var in operands_lower:
                        # Check what value is being written
                        # Pattern: mov [auth_var], 1 (setting to true without check)
                        if "1" in operands or "true" in operands_lower:
                            vuln_var = Bool(f"auth_state_manip_{addr:x}")
                            solver.add(vuln_var == True)
                            logger.debug(f"Direct auth state write at {addr:#x}")

    def _detect_auth_logic_flaws(self, solver, disasm: List[Dict],
                                 calls: List[Dict], graph: Dict[str, Any]) -> None:
        """Detect logic flaws in authentication flow."""
        # Build call map
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is an auth check function
            is_auth_check = any(auth_func in target.lower()
                              for auth_func in self.AUTH_CHECK_FUNCTIONS)

            if not is_auth_check:
                continue

            # Find the instruction index
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Check what happens after the auth check
            # Look for return value handling
            has_return_check = False
            lookforward_range = 15

            for j in range(call_idx + 1, min(call_idx + lookforward_range, len(disasm))):
                instr = disasm[j]
                mnemonic = instr.get("mnemonic", "")

                # Look for test/cmp of return value
                if mnemonic in ["test", "cmp", "je", "jne", "jz", "jnz"]:
                    has_return_check = True
                    break

                # If we hit another call before checking, that's suspicious
                if instr.get("address") in call_map:
                    break

            if not has_return_check:
                # Auth check without return value validation
                vuln_var = Bool(f"auth_logic_flaw_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Auth check without return validation at {call_addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for authentication bypass.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        # Check all Bool variables for satisfied constraints
        for decl in solver.assertions():
            decl_str = str(decl)

            if "auth_bypass_missing_" in decl_str:
                findings.extend(self._create_missing_auth_finding(
                    decl_str, disasm, calls, strings))

            elif "auth_bypass_always_true_" in decl_str:
                findings.extend(self._create_always_true_finding(
                    decl_str, disasm, strings))

            elif "auth_bypass_hardcoded_" in decl_str or "auth_bypass_suspicious_" in decl_str:
                findings.extend(self._create_bypass_credential_finding(
                    decl_str, disasm, strings))

            elif "auth_state_manip_" in decl_str:
                findings.extend(self._create_state_manipulation_finding(
                    decl_str, disasm, calls))

            elif "auth_logic_flaw_" in decl_str:
                findings.extend(self._create_logic_flaw_finding(
                    decl_str, disasm, calls))

        return findings

    def _create_missing_auth_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for missing authentication check."""
        findings = []

        # Extract address from constraint name
        match = re.search(r"auth_bypass_missing_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        # Find the call
        call = next((c for c in calls if c.get("address") == addr), None)
        if not call:
            return findings

        target = call.get("target", "unknown")

        # Calculate confidence
        indicators = [ConfidenceIndicator.TAINT_CONFIRMED]

        # Higher confidence for critical operations
        critical_ops = ["delete", "transfer", "payment", "admin"]
        if any(op in target.lower() for op in critical_ops):
            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

        confidence = self.confidence_calc.calculate(indicators)

        findings.append({
            "type": "authentication_bypass",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"Sensitive operation '{target}' called without prior authentication check",
            "cwe": "CWE-287",
            "owasp": "A07:2021",
            "details": {
                "vulnerability": "Missing authentication check",
                "function": target,
                "issue": "No authentication validation before sensitive operation"
            },
            "remediation": self._get_remediation("missing_auth", target)
        })

        return findings

    def _create_always_true_finding(self, decl_str: str, disasm: List[Dict],
                                    strings: List[str]) -> List[Dict]:
        """Create finding for always-true authentication condition."""
        findings = []

        # Try to find the string or address
        if "auth_bypass_always_true_" in decl_str:
            # String-based
            for string in strings:
                if str(hash(string)) in decl_str:
                    confidence = self.confidence_calc.calculate([
                        ConfidenceIndicator.TAINT_CONFIRMED,
                        ConfidenceIndicator.MULTIPLE_INDICATORS
                    ])

                    findings.append({
                        "type": "authentication_bypass",
                        "severity": "CRITICAL",
                        "confidence": confidence,
                        "description": "Always-true condition in authentication logic",
                        "cwe": "CWE-287",
                        "owasp": "A07:2021",
                        "details": {
                            "vulnerability": "Always-true condition",
                            "pattern": string[:100],
                            "issue": "Authentication check that always succeeds"
                        },
                        "remediation": self._get_remediation("always_true")
                    })
                    break

        elif "auth_bypass_self_cmp_" in decl_str or "auth_bypass_xor_zero_" in decl_str:
            # Assembly-based
            match = re.search(r"_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)

                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "authentication_bypass",
                    "severity": "CRITICAL",
                    "confidence": confidence,
                    "address": addr,
                    "description": "Suspicious comparison pattern in authentication logic",
                    "cwe": "CWE-287",
                    "owasp": "A07:2021",
                    "details": {
                        "vulnerability": "Tautological comparison",
                        "issue": "Self-comparison or always-zero pattern"
                    },
                    "remediation": self._get_remediation("tautology")
                })

        return findings

    def _create_bypass_credential_finding(self, decl_str: str, disasm: List[Dict],
                                          strings: List[str]) -> List[Dict]:
        """Create finding for hardcoded bypass credentials."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                indicators = [ConfidenceIndicator.TAINT_CONFIRMED]

                # Higher confidence for explicit bypass keywords
                if any(kw in string.lower() for kw in ["bypass", "backdoor", "debug"]):
                    indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                confidence = self.confidence_calc.calculate(indicators)

                findings.append({
                    "type": "authentication_bypass",
                    "severity": "CRITICAL",
                    "confidence": confidence,
                    "description": "Hardcoded bypass credentials detected",
                    "cwe": "CWE-287",
                    "owasp": "A07:2021",
                    "details": {
                        "vulnerability": "Hardcoded bypass",
                        "credential": string[:100],
                        "issue": "Hardcoded credentials allow authentication bypass"
                    },
                    "remediation": self._get_remediation("hardcoded")
                })
                break

        return findings

    def _create_state_manipulation_finding(self, decl_str: str, disasm: List[Dict],
                                           calls: List[Dict]) -> List[Dict]:
        """Create finding for authentication state manipulation."""
        findings = []

        match = re.search(r"auth_state_manip_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED
        ])

        findings.append({
            "type": "authentication_bypass",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": "Direct manipulation of authentication state variable",
            "cwe": "CWE-287",
            "owasp": "A07:2021",
            "details": {
                "vulnerability": "Auth state manipulation",
                "issue": "Authentication state set without proper validation"
            },
            "remediation": self._get_remediation("state_manip")
        })

        return findings

    def _create_logic_flaw_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict]) -> List[Dict]:
        """Create finding for authentication logic flaw."""
        findings = []

        match = re.search(r"auth_logic_flaw_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        call = next((c for c in calls if c.get("address") == addr), None)
        if not call:
            return findings

        target = call.get("target", "unknown")

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT  # Inverted - suspicious pattern
        ])

        findings.append({
            "type": "authentication_bypass",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Authentication function '{target}' return value not checked",
            "cwe": "CWE-287",
            "owasp": "A07:2021",
            "details": {
                "vulnerability": "Logic flaw in auth check",
                "function": target,
                "issue": "Return value of authentication check ignored"
            },
            "remediation": self._get_remediation("logic_flaw", target)
        })

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "missing_auth": {
                "summary": "Add authentication check before sensitive operation",
                "steps": [
                    "1. Identify all sensitive operations requiring authentication",
                    "2. Add authentication verification before each operation",
                    "3. Return error if user is not authenticated",
                    "4. Log failed authentication attempts"
                ],
                "code_example": """
// BAD: No authentication check
void deleteUser(int userId) {
    database.delete("users", userId);
}

// GOOD: Proper authentication
void deleteUser(int userId, Session session) {
    if (!session.isAuthenticated()) {
        throw new UnauthorizedException("Must be logged in");
    }
    if (!session.hasPermission("delete_user")) {
        throw new ForbiddenException("Insufficient permissions");
    }
    database.delete("users", userId);
    logger.info("User " + session.getUserId() + " deleted user " + userId);
}
"""
            },
            "always_true": {
                "summary": "Remove always-true conditions in authentication logic",
                "steps": [
                    "1. Review authentication logic for tautologies",
                    "2. Ensure conditions properly validate credentials",
                    "3. Use proper comparison operators",
                    "4. Add comprehensive unit tests for authentication"
                ],
                "code_example": """
// BAD: Always true
if (username != null || true) {
    return true;
}

// BAD: Self-comparison
if (password == password) {
    return true;
}

// GOOD: Proper validation
if (username != null && password != null) {
    return verifyCredentials(username, password);
}
"""
            },
            "tautology": {
                "summary": "Fix tautological comparisons in authentication",
                "steps": [
                    "1. Review assembly or source for self-comparisons",
                    "2. Ensure comparing different values",
                    "3. Validate compiler optimization settings",
                    "4. Add runtime assertion checks"
                ],
                "code_example": """
// BAD: Self-comparison (always equal)
if (authResult == authResult) {
    grantAccess();
}

// GOOD: Compare with expected value
if (authResult == AUTH_SUCCESS) {
    grantAccess();
}
"""
            },
            "hardcoded": {
                "summary": "Remove hardcoded bypass credentials",
                "steps": [
                    "1. Remove all hardcoded credentials from code",
                    "2. Remove debug/backdoor authentication bypasses",
                    "3. Use environment variables or secure vaults for credentials",
                    "4. Implement proper debug mode with security controls"
                ],
                "code_example": """
// BAD: Hardcoded bypass
if (username == "admin" && password == "debug123") {
    return true;
}

// BAD: Debug bypass
if (DEBUG_MODE) {
    return true;  // Bypasses auth!
}

// GOOD: No hardcoded credentials
boolean authenticate(String username, String password) {
    String hashedPassword = getHashedPasswordFromDB(username);
    return verifyPassword(password, hashedPassword);
}
"""
            },
            "state_manip": {
                "summary": "Protect authentication state from manipulation",
                "steps": [
                    "1. Never directly set auth state without validation",
                    "2. Use secure session management",
                    "3. Implement HMAC or signed tokens",
                    "4. Validate state on every request"
                ],
                "code_example": """
// BAD: Direct state manipulation
isAuthenticated = true;

// GOOD: State set only after validation
boolean authenticate(String username, String password) {
    if (verifyCredentials(username, password)) {
        session.setAttribute("authenticated", true);
        session.setAttribute("userId", getUserId(username));
        return true;
    }
    return false;
}
"""
            },
            "logic_flaw": {
                "summary": "Check return value of authentication functions",
                "steps": [
                    "1. Always check return value of auth functions",
                    "2. Fail closed (deny by default)",
                    "3. Handle all possible return states",
                    "4. Add error logging for failed checks"
                ],
                "code_example": f"""
// BAD: Return value ignored
{context}(username, password);
processRequest();  // Continues regardless!

// GOOD: Return value checked
if (!{context}(username, password)) {{
    logger.warn("Authentication failed for: " + username);
    throw new AuthenticationException("Invalid credentials");
}}
processRequest();
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement proper authentication controls",
            "steps": [
                "1. Review authentication implementation",
                "2. Ensure proper validation before granting access",
                "3. Implement defense in depth",
                "4. Add comprehensive security testing"
            ]
        })
