"""
LDAP Injection Detector

Detects LDAP injection vulnerabilities including:
- Unsanitized user input in LDAP queries
- Missing input validation/escaping
- LDAP filter injection
- LDAP authentication bypass
- Blind LDAP injection

CWE-90: Improper Neutralization of Special Elements used in an LDAP Query
OWASP Top 10: A03:2021 - Injection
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


class LDAPInjectionDetector(DetectionModule):
    """Detector for LDAP injection vulnerabilities."""

    # LDAP query/search functions
    LDAP_FUNCTIONS = {
        # Java
        "search", "SearchControls", "DirContext.search",
        "LdapContext.search", "InitialDirContext.search",
        # Python
        "ldap.search", "ldap.search_s", "ldap.search_st",
        "ldap3.search", "Connection.search",
        # PHP
        "ldap_search", "ldap_read", "ldap_list",
        "ldap_compare", "ldap_bind",
        # .NET
        "DirectorySearcher", "DirectoryEntry.Search",
        "LdapConnection.Search",
        # C/C++
        "ldap_search_ext", "ldap_search_ext_s", "ldap_search_s"
    }

    # LDAP bind/authentication functions
    LDAP_AUTH_FUNCTIONS = {
        "ldap_bind", "ldap.bind", "bind_s", "simple_bind",
        "authenticate", "LdapConnection.Bind"
    }

    # Input sources for taint tracking
    INPUT_SOURCES = {
        # HTTP
        "getParameter", "getInputStream", "getReader",
        "request.body", "request.data", "request.form",
        "$_POST", "$_GET", "$_REQUEST",
        # Form inputs
        "username", "user", "login", "uid",
        "password", "passwd", "pwd"
    }

    # LDAP special characters that need escaping
    LDAP_SPECIAL_CHARS = [
        r"\*",  # Wildcard
        r"\(",  # Filter start
        r"\)",  # Filter end
        r"\\",  # Escape character
        r"\|",  # OR operator
        r"&",   # AND operator
        r"!",   # NOT operator
        r"=",   # Equals
        r">",   # Greater than
        r"<",   # Less than
        r"~",   # Approximate
    ]

    # LDAP filter patterns (for detection)
    LDAP_FILTER_PATTERNS = [
        r"\(\w+=",  # Basic filter: (cn=...)
        r"\(&",  # AND filter
        r"\(\|",  # OR filter
        r"\(!",  # NOT filter
        r"objectClass=",  # Common attribute
        r"sAMAccountName=",  # Active Directory
        r"uid=",  # LDAP uid
        r"cn=",  # Common name
        r"dn=",  # Distinguished name
    ]

    # LDAP injection attack patterns
    INJECTION_PATTERNS = [
        r"\*\)\(\|\(",  # *)(|(
        r"\)\(\|",  # )(|
        r"\*\)\(",  # *)(
        r"admin\*\)\(&",  # admin*)(&
        r"\)%00",  # Null byte injection
        r"[\*\(\)\\&\|!][\*\(\)\\&\|!]+",  # Multiple special chars
    ]

    # Safe escaping functions
    ESCAPE_FUNCTIONS = {
        "escapeLDAPSearchFilter", "escapeDN", "ldap.filter.escape_filter_chars",
        "ldap_escape", "Encode.forLDAP", "LdapEncoder.FilterEncode"
    }

    def __init__(self):
        """Initialize LDAP injection detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=30)
        self.pattern_matcher = PatternMatcher()

        # Add injection patterns
        for pattern in self.INJECTION_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "LDAP injection pattern")

        # Add escape functions as negative patterns
        for func in self.ESCAPE_FUNCTIONS:
            self.pattern_matcher.add_negative_pattern(
                re.escape(func), f"LDAP escaping: {func}")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for LDAP injection detection.

        Phase 1: Identify potential LDAP injection vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: User input in LDAP queries without escaping
        self._detect_tainted_ldap_queries(solver, disasm, calls, strings)

        # Check 2: String concatenation in LDAP filters
        self._detect_filter_concatenation(solver, disasm, calls, strings)

        # Check 3: Missing input validation for LDAP auth
        self._detect_unsafe_ldap_auth(solver, disasm, calls, strings)

        # Check 4: LDAP injection patterns in strings
        self._detect_injection_patterns(solver, strings)

        # Check 5: Dynamic LDAP filter construction
        self._detect_dynamic_filters(solver, disasm, calls, strings)

    def _detect_tainted_ldap_queries(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect user input flowing to LDAP queries without escaping."""
        call_map = {call["address"]: call for call in calls}
        tainted_vars = set()

        # Step 1: Track user input sources
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_input_source = any(source in target for source in self.INPUT_SOURCES)

            if is_input_source:
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call_addr), -1)

                if call_idx != -1 and call_idx + 1 < len(disasm):
                    next_instr = disasm[call_idx + 1]
                    if next_instr.get("mnemonic") in ["mov", "movl", "movq", "str"]:
                        operands = next_instr.get("operands", "")
                        if operands:
                            dest_var = operands.split(",")[0].strip()
                            tainted_vars.add(dest_var)

        # Step 2: Check if tainted data flows to LDAP functions
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_ldap_func = any(func in target for func in self.LDAP_FUNCTIONS)

            if not is_ldap_func:
                continue

            # Check if arguments use tainted data
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            uses_tainted = False
            has_escaping = False
            lookback = 20

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")
                operands = instr.get("operands", "")

                # Check for tainted variable usage
                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True

                # Check for escaping function
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(escape in prev_target for escape in self.ESCAPE_FUNCTIONS):
                        has_escaping = True

            if uses_tainted and not has_escaping:
                vuln_var = Bool(f"ldap_tainted_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Tainted LDAP query at {call_addr:#x}")

    def _detect_filter_concatenation(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect string concatenation used to build LDAP filters."""
        # Look for LDAP filter patterns in strings
        for string in strings:
            # Check if this looks like an LDAP filter
            has_filter_pattern = any(re.search(pattern, string)
                                   for pattern in self.LDAP_FILTER_PATTERNS)

            if not has_filter_pattern:
                continue

            # Check for string concatenation indicators
            concat_indicators = [
                r"\+",  # String concatenation
                r"concat\(",  # concat function
                r"sprintf",  # Format string
                r"format\(",  # String format
                r"%s",  # Format placeholder
                r"\{\}",  # Python format
                r"\$\{",  # Template string
            ]

            has_concatenation = any(re.search(indicator, string)
                                  for indicator in concat_indicators)

            if has_concatenation:
                vuln_var = Bool(f"ldap_concat_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"LDAP filter concatenation: {string[:50]}")

    def _detect_unsafe_ldap_auth(self, solver, disasm: List[Dict],
                                calls: List[Dict], strings: List[str]) -> None:
        """Detect unsafe LDAP authentication."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_ldap_auth = any(auth in target for auth in self.LDAP_AUTH_FUNCTIONS)

            if not is_ldap_auth:
                continue

            # Check for input validation before auth
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            has_validation = False
            lookback = 25

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    # Look for validation/escaping functions
                    if any(keyword in prev_target.lower()
                          for keyword in ["validate", "escape", "sanitize", "check"]):
                        has_validation = True
                        break

            if not has_validation:
                vuln_var = Bool(f"ldap_unsafe_auth_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Unsafe LDAP auth at {call_addr:#x}")

    def _detect_injection_patterns(self, solver, strings: List[str]) -> None:
        """Detect LDAP injection attack patterns in strings."""
        for string in strings:
            # Check for injection patterns
            matches = self.pattern_matcher.match(string)

            if matches:
                vuln_var = Bool(f"ldap_injection_pattern_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"LDAP injection pattern: {string[:50]}")

    def _detect_dynamic_filters(self, solver, disasm: List[Dict],
                               calls: List[Dict], strings: List[str]) -> None:
        """Detect dynamically constructed LDAP filters."""
        # Look for string building operations near LDAP calls
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_ldap_func = any(func in target for func in self.LDAP_FUNCTIONS)

            if not is_ldap_func:
                continue

            # Check for string building operations before the call
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            string_building_count = 0
            lookback = 15

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                mnemonic = instr.get("mnemonic", "")

                # Count string operations
                if mnemonic in ["mov", "movl", "movq", "strcat", "strcpy", "sprintf"]:
                    string_building_count += 1

            # If many string operations before LDAP call, likely dynamic filter
            if string_building_count >= 3:
                vuln_var = Bool(f"ldap_dynamic_filter_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Dynamic LDAP filter at {call_addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for LDAP injection.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "ldap_tainted_" in decl_str:
                findings.extend(self._create_tainted_finding(
                    decl_str, disasm, calls))

            elif "ldap_concat_" in decl_str:
                findings.extend(self._create_concat_finding(
                    decl_str, strings))

            elif "ldap_unsafe_auth_" in decl_str:
                findings.extend(self._create_unsafe_auth_finding(
                    decl_str, disasm, calls))

            elif "ldap_injection_pattern_" in decl_str:
                findings.extend(self._create_injection_pattern_finding(
                    decl_str, strings))

            elif "ldap_dynamic_filter_" in decl_str:
                findings.extend(self._create_dynamic_filter_finding(
                    decl_str, disasm, calls))

        return findings

    def _create_tainted_finding(self, decl_str: str, disasm: List[Dict],
                               calls: List[Dict]) -> List[Dict]:
        """Create finding for tainted LDAP query."""
        findings = []

        match = re.search(r"ldap_tainted_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "ldap_injection",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"User input in LDAP query without escaping in '{target}'",
            "cwe": "CWE-90",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "LDAP injection",
                "function": target,
                "issue": "User-controlled data used in LDAP query without sanitization"
            },
            "remediation": self._get_remediation("tainted")
        })

        return findings

    def _create_concat_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for LDAP filter concatenation."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "ldap_injection",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "LDAP filter built using string concatenation",
                    "cwe": "CWE-90",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "Unsafe LDAP filter construction",
                        "filter": string[:100],
                        "issue": "String concatenation can lead to LDAP injection"
                    },
                    "remediation": self._get_remediation("concat")
                })
                break

        return findings

    def _create_unsafe_auth_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe LDAP authentication."""
        findings = []

        match = re.search(r"ldap_unsafe_auth_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT  # Missing validation
        ])

        findings.append({
            "type": "ldap_injection",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"LDAP authentication without input validation in '{target}'",
            "cwe": "CWE-90",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Unsafe LDAP authentication",
                "function": target,
                "issue": "Authentication credentials not validated before LDAP bind"
            },
            "remediation": self._get_remediation("unsafe_auth")
        })

        return findings

    def _create_injection_pattern_finding(self, decl_str: str,
                                         strings: List[str]) -> List[Dict]:
        """Create finding for LDAP injection pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "ldap_injection",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "LDAP injection attack pattern detected",
                    "cwe": "CWE-90",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "LDAP injection pattern",
                        "pattern": string[:100],
                        "issue": "String contains LDAP injection metacharacters"
                    },
                    "remediation": self._get_remediation("injection_pattern")
                })
                break

        return findings

    def _create_dynamic_filter_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for dynamic LDAP filter."""
        findings = []

        match = re.search(r"ldap_dynamic_filter_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "ldap_injection",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": f"Dynamically constructed LDAP filter in '{target}'",
            "cwe": "CWE-90",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Dynamic LDAP filter",
                "function": target,
                "issue": "LDAP filter built at runtime may be vulnerable to injection"
            },
            "remediation": self._get_remediation("dynamic")
        })

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "tainted": {
                "summary": "Escape all user input before using in LDAP queries",
                "steps": [
                    "1. Use parameterized LDAP queries when possible",
                    "2. Escape LDAP special characters in user input",
                    "3. Validate input against whitelist",
                    "4. Use LDAP escaping libraries"
                ],
                "code_example": """
// BAD: User input directly in LDAP filter
String username = request.getParameter("username");
String filter = "(uid=" + username + ")";
ctx.search("ou=users,dc=example,dc=com", filter, controls);

// GOOD: Escape LDAP filter characters (Java)
import org.owasp.encoder.Encode;

String username = request.getParameter("username");
String safeUsername = Encode.forLDAP(username);
String filter = "(uid=" + safeUsername + ")";
ctx.search("ou=users,dc=example,dc=com", filter, controls);

// GOOD: Custom escaping function
public static String escapeLDAPSearchFilter(String filter) {
    StringBuilder sb = new StringBuilder();
    for (char c : filter.toCharArray()) {
        switch (c) {
            case '\\\\': sb.append("\\\\5c"); break;
            case '*':  sb.append("\\\\2a"); break;
            case '(':  sb.append("\\\\28"); break;
            case ')':  sb.append("\\\\29"); break;
            case '\\0': sb.append("\\\\00"); break;
            default:  sb.append(c);
        }
    }
    return sb.toString();
}

// Python - Use ldap3 with proper escaping
from ldap3 import Connection, Server
from ldap3.utils.conv import escape_filter_chars

username = request.form['username']
safe_username = escape_filter_chars(username)
search_filter = f'(uid={safe_username})'

conn = Connection(server, user=dn, password=pwd)
conn.search('ou=users,dc=example,dc=com', search_filter)

// PHP - Escape LDAP values
function ldap_escape($str) {
    $metaChars = array('\\\\', '*', '(', ')', chr(0));
    $quotedMetaChars = array();
    foreach ($metaChars as $key => $value) {
        $quotedMetaChars[$key] = '\\\\' . str_pad(dechex(ord($value)), 2, '0');
    }
    return str_replace($metaChars, $quotedMetaChars, $str);
}

$username = $_POST['username'];
$safe_username = ldap_escape($username);
$filter = "(uid=$safe_username)";
"""
            },
            "concat": {
                "summary": "Use parameterized queries or proper escaping",
                "steps": [
                    "1. Avoid string concatenation for LDAP filters",
                    "2. Use library functions with proper escaping",
                    "3. Validate all components before concatenation",
                    "4. Use whitelist for attribute names"
                ],
                "code_example": """
// BAD: String concatenation
String filter = "(&(objectClass=user)(cn=" + userInput + "))";

// GOOD: Escape before concatenation
String filter = "(&(objectClass=user)(cn=" +
                escapeLDAPSearchFilter(userInput) + "))";

// BETTER: Use parameterized approach
LDAPSearchFilter searchFilter = new LDAPSearchFilter();
searchFilter.and()
    .equalTo("objectClass", "user")
    .equalTo("cn", userInput);  // Automatically escaped
"""
            },
            "unsafe_auth": {
                "summary": "Validate and escape credentials before LDAP bind",
                "steps": [
                    "1. Validate username format (alphanumeric, length)",
                    "2. Escape special characters in DN",
                    "3. Use prepared statements or escaping functions",
                    "4. Implement rate limiting for failed attempts"
                ],
                "code_example": """
// BAD: Direct use of user input in bind
String username = request.getParameter("username");
String password = request.getParameter("password");
String dn = "uid=" + username + ",ou=users,dc=example,dc=com";
ctx.bind(dn, password);

// GOOD: Validate and escape
String username = request.getParameter("username");
String password = request.getParameter("password");

// 1. Validate username format
if (!username.matches("^[a-zA-Z0-9_]{3,20}$")) {
    throw new ValidationException("Invalid username format");
}

// 2. Escape DN components
String safeDN = "uid=" + escapeDN(username) + ",ou=users,dc=example,dc=com";

// 3. Authenticate
try {
    ctx.bind(safeDN, password);
} catch (AuthenticationException e) {
    logger.warn("Failed login for: " + username);
    // Rate limiting check here
    throw e;
}

// escapeDN function
public static String escapeDN(String name) {
    StringBuilder sb = new StringBuilder();
    if (name.length() > 0 && (name.charAt(0) == ' ' || name.charAt(0) == '#')) {
        sb.append('\\\\');
    }
    for (char c : name.toCharArray()) {
        switch (c) {
            case '\\\\': sb.append("\\\\\\\\"); break;
            case ',':  sb.append("\\\\,"); break;
            case '+':  sb.append("\\\\+"); break;
            case '\"': sb.append("\\\\\""); break;
            case '<':  sb.append("\\\\<"); break;
            case '>':  sb.append("\\\\>"); break;
            case ';':  sb.append("\\\\;"); break;
            default: sb.append(c);
        }
    }
    if (name.length() > 1 && name.charAt(name.length() - 1) == ' ') {
        sb.insert(sb.length() - 1, '\\\\');
    }
    return sb.toString();
}
"""
            },
            "injection_pattern": {
                "summary": "Reject input containing LDAP metacharacters",
                "steps": [
                    "1. Validate input against whitelist",
                    "2. Reject suspicious patterns",
                    "3. Log injection attempts",
                    "4. Use proper escaping for allowed input"
                ],
                "code_example": """
// Input validation before LDAP query
String input = request.getParameter("search");

// Reject suspicious patterns
String[] suspiciousPatterns = {
    "\\\\*\\\\)\\\\(\\\\|\\\\(",  // *)(|(
    "\\\\)\\\\(\\\\|",            // )(|
    "admin\\\\*\\\\)",           // admin*)
};

for (String pattern : suspiciousPatterns) {
    if (input.matches(".*" + pattern + ".*")) {
        logger.warn("LDAP injection attempt: " + input +
                   " from " + request.getRemoteAddr());
        throw new SecurityException("Invalid input");
    }
}

// Whitelist validation
if (!input.matches("^[a-zA-Z0-9 ]{1,50}$")) {
    throw new ValidationException("Only alphanumeric characters allowed");
}

// Even with validation, still escape
String safeInput = escapeLDAPSearchFilter(input);
"""
            },
            "dynamic": {
                "summary": "Use parameterized queries and proper escaping",
                "steps": [
                    "1. Minimize dynamic filter construction",
                    "2. Use query builder with automatic escaping",
                    "3. Validate all components separately",
                    "4. Use whitelist for dynamic parts"
                ],
                "code_example": """
// BAD: Dynamically building filter
StringBuilder filter = new StringBuilder();
filter.append("(&");
filter.append("(objectClass=").append(userClass).append(")");
filter.append("(").append(userAttr).append("=").append(userValue).append(")");
filter.append(")");

// GOOD: Use query builder (pseudo-code)
LDAPQueryBuilder query = new LDAPQueryBuilder();
query.and()
    .equalTo("objectClass", validateClass(userClass))
    .equalTo(validateAttribute(userAttr), userValue);  // userValue auto-escaped

String filter = query.build();

// Validation functions
private String validateClass(String className) {
    Set<String> allowedClasses = Set.of("user", "group", "organizationalUnit");
    if (!allowedClasses.contains(className)) {
        throw new ValidationException("Invalid object class");
    }
    return className;
}

private String validateAttribute(String attr) {
    Set<String> allowedAttrs = Set.of("cn", "uid", "mail", "sn");
    if (!allowedAttrs.contains(attr)) {
        throw new ValidationException("Invalid attribute");
    }
    return attr;
}
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Escape user input in LDAP queries",
            "steps": [
                "1. Use LDAP escaping functions",
                "2. Validate input against whitelist",
                "3. Avoid string concatenation",
                "4. Use parameterized queries when possible"
            ]
        })
