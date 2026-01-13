"""
JWT (JSON Web Token) Vulnerabilities Detector

Detects JWT implementation vulnerabilities including:
- Algorithm confusion (alg=none, RS256→HS256)
- Missing signature validation
- Weak signing secrets
- Expired token acceptance
- Missing claims validation (iss, aud, exp)
- Information disclosure in JWT payload

CWE-347: Improper Verification of Cryptographic Signature
CWE-287: Improper Authentication
OWASP Top 10: A02:2021 - Cryptographic Failures, A07:2021 - Identification and Authentication Failures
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


class JWTVulnerabilitiesDetector(DetectionModule):
    """Detector for JWT implementation vulnerabilities."""

    # JWT libraries and functions
    JWT_LIBRARIES = {
        "jsonwebtoken", "jwt", "pyjwt", "jose",
        "jjwt", "nimbus-jose-jwt", "auth0/jwt"
    }

    JWT_DECODE_FUNCTIONS = {
        "jwt.decode", "JWT.decode", "decode",
        "jwt.verify", "JWT.verify", "verify",
        "parseToken", "verifyToken", "validateToken"
    }

    JWT_ENCODE_FUNCTIONS = {
        "jwt.encode", "JWT.encode", "encode",
        "jwt.sign", "JWT.sign", "sign",
        "createToken", "generateToken", "issueToken"
    }

    # Weak algorithms
    WEAK_ALGORITHMS = {
        "none", "None", "NONE",  # No signature
        "HS256"  # Symmetric, vulnerable to alg confusion
    }

    # Secure algorithms
    SECURE_ALGORITHMS = {
        "RS256", "RS384", "RS512",  # RSA
        "ES256", "ES384", "ES512",  # ECDSA
        "PS256", "PS384", "PS512"   # RSA-PSS
    }

    # JWT claims to validate
    REQUIRED_CLAIMS = {
        "exp",  # Expiration time
        "iat",  # Issued at
        "nbf",  # Not before
        "iss",  # Issuer
        "aud"   # Audience
    }

    # Sensitive data patterns (shouldn't be in JWT)
    SENSITIVE_PATTERNS = [
        r"password", r"passwd", r"pwd",
        r"secret", r"api[_-]?key", r"token",
        r"credit[_-]?card", r"ssn", r"social[_-]?security"
    ]

    # Signature validation bypass patterns
    BYPASS_PATTERNS = [
        r"verify\s*=\s*False",
        r"verify:\s*false",
        r"verify_signature\s*=\s*False",
        r"options\s*=\s*{\s*verify_signature:\s*false"
    ]

    # Weak secret patterns
    WEAK_SECRET_PATTERNS = [
        r"secret\s*=\s*['\"]secret['\"]",
        r"key\s*=\s*['\"]key['\"]",
        r"jwt[_-]?secret\s*=\s*['\"][\w]{1,8}['\"]"
    ]

    def __init__(self):
        """Initialize JWT vulnerabilities detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=30)
        self.pattern_matcher = PatternMatcher()

        # Add patterns
        for pattern in self.BYPASS_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Signature verification bypass")

        for pattern in self.WEAK_SECRET_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Weak JWT secret")

        for pattern in self.SENSITIVE_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Sensitive data in JWT")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for JWT vulnerability detection.

        Phase 1: Identify potential JWT vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: Algorithm confusion vulnerabilities
        self._detect_algorithm_confusion(solver, disasm, calls, strings)

        # Check 2: Missing signature validation
        self._detect_missing_signature_validation(solver, disasm, calls, strings)

        # Check 3: Weak signing secrets
        self._detect_weak_secrets(solver, disasm, calls, strings)

        # Check 4: Missing expiration validation
        self._detect_missing_expiration_check(solver, disasm, calls, strings)

        # Check 5: Missing claims validation
        self._detect_missing_claims_validation(solver, disasm, calls, strings)

        # Check 6: Sensitive data in JWT payload
        self._detect_sensitive_data_in_jwt(solver, disasm, calls, strings)

    def _detect_algorithm_confusion(self, solver, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> None:
        """Detect algorithm confusion vulnerabilities."""
        # Check for "alg=none" or weak algorithms in strings
        for string in strings:
            string_lower = string.lower()

            # Check for none algorithm
            if re.search(r"alg['\"]?\s*[:=]\s*['\"]?none['\"]?", string_lower):
                vuln_var = Bool(f"jwt_alg_none_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug("JWT alg=none detected")

            # Check for algorithm not being validated
            if "algorithm" in string_lower and "verify" not in string_lower:
                if any(alg in string for alg in self.WEAK_ALGORITHMS):
                    vuln_var = Bool(f"jwt_weak_alg_{hash(string)}")
                    solver.add(vuln_var == True)

        # Check function calls for algorithm specification
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is JWT decode
            is_jwt_decode = any(func in target for func in self.JWT_DECODE_FUNCTIONS)

            if not is_jwt_decode:
                continue

            # Look for algorithm specification
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Check nearby instructions for algorithm parameter
            has_algorithm_check = False
            lookback = 15

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                # Check if algorithm is being set
                if "algorithm" in operands or "alg" in operands:
                    has_algorithm_check = True
                    break

            # If no algorithm specified, default might be vulnerable
            if not has_algorithm_check:
                vuln_var = Bool(f"jwt_no_alg_specified_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"JWT decode without algorithm specification at {call_addr:#x}")

    def _detect_missing_signature_validation(self, solver, disasm: List[Dict],
                                            calls: List[Dict], strings: List[str]) -> None:
        """Detect missing JWT signature validation."""
        # Check strings for bypass patterns
        for string in strings:
            matches = self.pattern_matcher.match(string)
            for match in matches:
                if "verification bypass" in match.lower():
                    vuln_var = Bool(f"jwt_verify_bypass_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"JWT signature verification bypass: {string[:50]}")

        # Check function calls
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_jwt_decode = any(func in target for func in self.JWT_DECODE_FUNCTIONS)

            if not is_jwt_decode:
                continue

            # Look for verify parameter being set to false
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            lookback = 20
            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                # Check for verify=false patterns
                if "verify" in operands and ("0" in operands or "false" in operands):
                    vuln_var = Bool(f"jwt_verify_disabled_{call_addr:x}")
                    solver.add(vuln_var == True)
                    logger.debug(f"JWT verification disabled at {call_addr:#x}")
                    break

    def _detect_weak_secrets(self, solver, disasm: List[Dict],
                            calls: List[Dict], strings: List[str]) -> None:
        """Detect weak JWT signing secrets."""
        for string in strings:
            # Check for weak secret patterns
            matches = self.pattern_matcher.match(string)
            for match in matches:
                if "weak jwt secret" in match.lower():
                    vuln_var = Bool(f"jwt_weak_secret_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Weak JWT secret: {string[:50]}")

            # Check for short secrets (< 32 chars for HS256)
            if "jwt" in string.lower() or "secret" in string.lower():
                # Extract potential secret value
                secret_match = re.search(r"['\"](\w+)['\"]", string)
                if secret_match:
                    secret = secret_match.group(1)
                    if len(secret) < 32:
                        vuln_var = Bool(f"jwt_short_secret_{hash(string)}")
                        solver.add(vuln_var == True)
                        logger.debug(f"Short JWT secret: {len(secret)} chars")

    def _detect_missing_expiration_check(self, solver, disasm: List[Dict],
                                        calls: List[Dict], strings: List[str]) -> None:
        """Detect missing expiration time validation."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_jwt_decode = any(func in target for func in self.JWT_DECODE_FUNCTIONS)

            if not is_jwt_decode:
                continue

            # Check if expiration is being validated
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Look for exp claim check
            has_exp_check = False
            lookforward = 30

            for j in range(call_idx, min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                if "exp" in operands:
                    has_exp_check = True
                    break

            # Also check strings for verify_exp option
            if not has_exp_check:
                for string in strings:
                    if "verify_exp" in string.lower() or "check_exp" in string.lower():
                        has_exp_check = True
                        break

            if not has_exp_check:
                vuln_var = Bool(f"jwt_no_exp_check_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"JWT without expiration check at {call_addr:#x}")

    def _detect_missing_claims_validation(self, solver, disasm: List[Dict],
                                         calls: List[Dict], strings: List[str]) -> None:
        """Detect missing validation of required JWT claims."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_jwt_decode = any(func in target for func in self.JWT_DECODE_FUNCTIONS)

            if not is_jwt_decode:
                continue

            # Check which claims are being validated
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            validated_claims = set()
            lookforward = 40

            # Look for claim validation
            for j in range(call_idx, min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                for claim in self.REQUIRED_CLAIMS:
                    if claim in operands:
                        validated_claims.add(claim)

            # Check strings too
            for string in strings:
                for claim in self.REQUIRED_CLAIMS:
                    if claim in string.lower():
                        validated_claims.add(claim)

            # Critical claims missing?
            critical_claims = {"iss", "aud"}
            missing_critical = critical_claims - validated_claims

            if missing_critical:
                vuln_var = Bool(f"jwt_missing_claims_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"JWT missing claims validation at {call_addr:#x}: {missing_critical}")

    def _detect_sensitive_data_in_jwt(self, solver, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> None:
        """Detect sensitive data being stored in JWT payload."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_jwt_encode = any(func in target for func in self.JWT_ENCODE_FUNCTIONS)

            if not is_jwt_encode:
                continue

            # Look for sensitive data being added to payload
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Check nearby strings for sensitive data
            lookback = 25
            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                for pattern in self.SENSITIVE_PATTERNS:
                    if re.search(pattern, operands):
                        vuln_var = Bool(f"jwt_sensitive_data_{call_addr:x}")
                        solver.add(vuln_var == True)
                        logger.debug(f"Sensitive data in JWT at {call_addr:#x}")
                        break

        # Also check strings for sensitive data in JWT context
        for string in strings:
            if "jwt" in string.lower() or "payload" in string.lower():
                for pattern in self.SENSITIVE_PATTERNS:
                    if re.search(pattern, string.lower()):
                        vuln_var = Bool(f"jwt_sensitive_string_{hash(string)}")
                        solver.add(vuln_var == True)
                        logger.debug(f"Sensitive data in JWT string: {string[:50]}")
                        break

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for JWT vulnerabilities.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "jwt_alg_none_" in decl_str or "jwt_weak_alg_" in decl_str or "jwt_no_alg_specified_" in decl_str:
                findings.extend(self._create_algorithm_finding(
                    decl_str, disasm, calls, strings))

            elif "jwt_verify_bypass_" in decl_str or "jwt_verify_disabled_" in decl_str:
                findings.extend(self._create_verification_finding(
                    decl_str, disasm, calls, strings))

            elif "jwt_weak_secret_" in decl_str or "jwt_short_secret_" in decl_str:
                findings.extend(self._create_weak_secret_finding(
                    decl_str, disasm, calls, strings))

            elif "jwt_no_exp_check_" in decl_str:
                findings.extend(self._create_expiration_finding(
                    decl_str, disasm, calls))

            elif "jwt_missing_claims_" in decl_str:
                findings.extend(self._create_claims_finding(
                    decl_str, disasm, calls))

            elif "jwt_sensitive_data_" in decl_str or "jwt_sensitive_string_" in decl_str:
                findings.extend(self._create_sensitive_data_finding(
                    decl_str, disasm, calls, strings))

        return findings

    def _create_algorithm_finding(self, decl_str: str, disasm: List[Dict],
                                  calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for algorithm confusion vulnerability."""
        findings = []

        if "jwt_alg_none_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    confidence = self.confidence_calc.calculate([
                        ConfidenceIndicator.TAINT_CONFIRMED,
                        ConfidenceIndicator.MULTIPLE_INDICATORS
                    ])

                    findings.append({
                        "type": "jwt_vulnerability",
                        "severity": "CRITICAL",
                        "confidence": confidence,
                        "description": "JWT accepts 'none' algorithm (no signature)",
                        "cwe": "CWE-347",
                        "owasp": "A02:2021",
                        "details": {
                            "vulnerability": "Algorithm confusion - none",
                            "pattern": string[:100],
                            "issue": "JWT can be forged without signature"
                        },
                        "remediation": self._get_remediation("alg_none")
                    })
                    break

        elif "jwt_no_alg_specified_" in decl_str:
            match = re.search(r"jwt_no_alg_specified_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.SANITIZATION_PRESENT
                ])

                findings.append({
                    "type": "jwt_vulnerability",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "address": addr,
                    "description": "JWT decode without algorithm specification",
                    "cwe": "CWE-347",
                    "owasp": "A02:2021",
                    "details": {
                        "vulnerability": "Missing algorithm specification",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "May accept weak or no algorithm"
                    },
                    "remediation": self._get_remediation("no_alg_spec")
                })

        return findings

    def _create_verification_finding(self, decl_str: str, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for disabled signature verification."""
        findings = []

        if "jwt_verify_bypass_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    confidence = self.confidence_calc.calculate([
                        ConfidenceIndicator.TAINT_CONFIRMED,
                        ConfidenceIndicator.MULTIPLE_INDICATORS
                    ])

                    findings.append({
                        "type": "jwt_vulnerability",
                        "severity": "CRITICAL",
                        "confidence": confidence,
                        "description": "JWT signature verification disabled",
                        "cwe": "CWE-347",
                        "owasp": "A02:2021",
                        "details": {
                            "vulnerability": "Signature verification bypass",
                            "pattern": string[:100],
                            "issue": "JWT accepted without signature validation"
                        },
                        "remediation": self._get_remediation("verify_disabled")
                    })
                    break

        elif "jwt_verify_disabled_" in decl_str:
            match = re.search(r"jwt_verify_disabled_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED,
                    ConfidenceIndicator.MULTIPLE_INDICATORS
                ])

                findings.append({
                    "type": "jwt_vulnerability",
                    "severity": "CRITICAL",
                    "confidence": confidence,
                    "address": addr,
                    "description": "JWT verification explicitly disabled",
                    "cwe": "CWE-347",
                    "owasp": "A02:2021",
                    "details": {
                        "vulnerability": "Disabled signature verification",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "verify=False parameter detected"
                    },
                    "remediation": self._get_remediation("verify_disabled")
                })

        return findings

    def _create_weak_secret_finding(self, decl_str: str, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for weak JWT signing secret."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "jwt_vulnerability",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "Weak JWT signing secret detected",
                    "cwe": "CWE-347",
                    "owasp": "A02:2021",
                    "details": {
                        "vulnerability": "Weak signing secret",
                        "pattern": string[:100],
                        "issue": "JWT secret is too short or predictable"
                    },
                    "remediation": self._get_remediation("weak_secret")
                })
                break

        return findings

    def _create_expiration_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict]) -> List[Dict]:
        """Create finding for missing expiration check."""
        findings = []

        match = re.search(r"jwt_no_exp_check_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT
        ])

        findings.append({
            "type": "jwt_vulnerability",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "JWT expiration time not validated",
            "cwe": "CWE-287",
            "owasp": "A07:2021",
            "details": {
                "vulnerability": "Missing expiration check",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Expired tokens may be accepted"
            },
            "remediation": self._get_remediation("no_exp")
        })

        return findings

    def _create_claims_finding(self, decl_str: str, disasm: List[Dict],
                              calls: List[Dict]) -> List[Dict]:
        """Create finding for missing claims validation."""
        findings = []

        match = re.search(r"jwt_missing_claims_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT
        ])

        findings.append({
            "type": "jwt_vulnerability",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "JWT critical claims not validated (iss, aud)",
            "cwe": "CWE-287",
            "owasp": "A07:2021",
            "details": {
                "vulnerability": "Missing claims validation",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Issuer and audience not verified"
            },
            "remediation": self._get_remediation("missing_claims")
        })

        return findings

    def _create_sensitive_data_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for sensitive data in JWT."""
        findings = []

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        if "jwt_sensitive_string_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    findings.append({
                        "type": "jwt_vulnerability",
                        "severity": "MEDIUM",
                        "confidence": confidence,
                        "description": "Sensitive data may be stored in JWT payload",
                        "cwe": "CWE-200",
                        "owasp": "A02:2021",
                        "details": {
                            "vulnerability": "Information disclosure",
                            "pattern": string[:100],
                            "issue": "JWT payload is base64-encoded, not encrypted"
                        },
                        "remediation": self._get_remediation("sensitive_data")
                    })
                    break

        elif "jwt_sensitive_data_" in decl_str:
            match = re.search(r"jwt_sensitive_data_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                findings.append({
                    "type": "jwt_vulnerability",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "address": addr,
                    "description": "Sensitive data added to JWT payload",
                    "cwe": "CWE-200",
                    "owasp": "A02:2021",
                    "details": {
                        "vulnerability": "Information disclosure",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "Sensitive data in JWT can be read by anyone"
                    },
                    "remediation": self._get_remediation("sensitive_data")
                })

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "alg_none": {
                "summary": "Reject JWTs with 'none' algorithm",
                "steps": [
                    "1. Explicitly specify allowed algorithms",
                    "2. Reject tokens with alg=none",
                    "3. Use asymmetric algorithms (RS256, ES256)",
                    "4. Never trust the algorithm from the token header"
                ],
                "code_example": """
// BAD: Accepts any algorithm including 'none'
const decoded = jwt.decode(token);

// GOOD: Specify allowed algorithms (Node.js)
const decoded = jwt.verify(token, publicKey, {
    algorithms: ['RS256']  // Only allow RS256
});

// GOOD: Python
decoded = jwt.decode(token, public_key, algorithms=['RS256'])

// GOOD: Java
Algorithm algorithm = Algorithm.RSA256(publicKey, privateKey);
JWTVerifier verifier = JWT.require(algorithm).build();
DecodedJWT jwt = verifier.verify(token);
"""
            },
            "no_alg_spec": {
                "summary": "Always specify allowed algorithms",
                "steps": [
                    "1. Define whitelist of allowed algorithms",
                    "2. Reject tokens using other algorithms",
                    "3. Prefer asymmetric algorithms (RS256, ES256)",
                    "4. Document algorithm choice"
                ],
                "code_example": """
// BAD: No algorithm specified
jwt.verify(token, secret)

// GOOD: Explicit algorithm whitelist
jwt.verify(token, publicKey, {
    algorithms: ['RS256', 'ES256']
})
"""
            },
            "verify_disabled": {
                "summary": "Always verify JWT signatures",
                "steps": [
                    "1. Remove verify=False or similar options",
                    "2. Always validate signature before trusting token",
                    "3. Use proper public key for verification",
                    "4. Handle verification errors securely"
                ],
                "code_example": """
// BAD: Verification disabled
const decoded = jwt.decode(token, {complete: true});  // No verification!

// BAD: Explicitly disabled
decoded = jwt.decode(token, secret, verify=False)  // Python

// GOOD: Proper verification
try {
    const decoded = jwt.verify(token, publicKey, {
        algorithms: ['RS256'],
        issuer: 'https://example.com',
        audience: 'my-app'
    });
} catch (err) {
    throw new UnauthorizedException('Invalid token');
}
"""
            },
            "weak_secret": {
                "summary": "Use strong, randomly generated secrets",
                "steps": [
                    "1. Generate secret with cryptographically secure RNG",
                    "2. Use at least 256 bits (32 bytes) for HS256",
                    "3. Store secret securely (environment variable, vault)",
                    "4. Better yet, use asymmetric algorithms (RS256)"
                ],
                "code_example": """
// BAD: Weak secret
const secret = "secret";
const secret = "myapp123";

// GOOD: Strong random secret
const crypto = require('crypto');
const secret = crypto.randomBytes(64).toString('hex');

// BETTER: Use asymmetric algorithm (RS256)
const privateKey = fs.readFileSync('private.key');
const publicKey = fs.readFileSync('public.key');

const token = jwt.sign(payload, privateKey, {
    algorithm: 'RS256'
});

const decoded = jwt.verify(token, publicKey, {
    algorithms: ['RS256']
});
"""
            },
            "no_exp": {
                "summary": "Validate JWT expiration time",
                "steps": [
                    "1. Always include exp claim when creating JWTs",
                    "2. Set reasonable expiration (15min-1hr for access tokens)",
                    "3. Validate exp claim when verifying",
                    "4. Use refresh tokens for long-lived sessions"
                ],
                "code_example": """
// Creating JWT with expiration
const token = jwt.sign(
    {
        userId: user.id,
        exp: Math.floor(Date.now() / 1000) + (60 * 15)  // 15 minutes
    },
    privateKey,
    { algorithm: 'RS256' }
);

// Verifying expiration (most libraries do this by default)
const decoded = jwt.verify(token, publicKey, {
    algorithms: ['RS256']
    // exp is validated automatically
});

// Python: Explicit expiration validation
decoded = jwt.decode(
    token,
    public_key,
    algorithms=['RS256'],
    options={'verify_exp': True}
)
"""
            },
            "missing_claims": {
                "summary": "Validate issuer and audience claims",
                "steps": [
                    "1. Include iss (issuer) claim in all JWTs",
                    "2. Include aud (audience) claim to prevent token reuse",
                    "3. Validate both claims during verification",
                    "4. Reject tokens with incorrect iss or aud"
                ],
                "code_example": """
// Creating JWT with claims
const token = jwt.sign(
    payload,
    privateKey,
    {
        algorithm: 'RS256',
        expiresIn: '15m',
        issuer: 'https://auth.example.com',
        audience: 'my-app-api'
    }
);

// Verifying claims
const decoded = jwt.verify(token, publicKey, {
    algorithms: ['RS256'],
    issuer: 'https://auth.example.com',
    audience: 'my-app-api'
});

// Manual validation if needed
if (decoded.iss !== 'https://auth.example.com') {
    throw new Error('Invalid issuer');
}
if (decoded.aud !== 'my-app-api') {
    throw new Error('Invalid audience');
}
"""
            },
            "sensitive_data": {
                "summary": "Don't store sensitive data in JWT payload",
                "steps": [
                    "1. JWT payload is base64-encoded, NOT encrypted",
                    "2. Never include passwords, secrets, or PII",
                    "3. Only include user ID and non-sensitive claims",
                    "4. Use JWE (JSON Web Encryption) if encryption needed"
                ],
                "code_example": """
// BAD: Sensitive data in JWT
const token = jwt.sign({
    userId: user.id,
    email: user.email,
    password: user.password,  // NEVER!
    ssn: user.ssn,  // NEVER!
    creditCard: user.creditCard  // NEVER!
}, secret);

// GOOD: Only non-sensitive data
const token = jwt.sign({
    sub: user.id,  // Subject (user ID)
    roles: ['user'],  // User roles
    iat: Date.now() / 1000,  // Issued at
    exp: Date.now() / 1000 + 900  // Expires in 15 min
}, privateKey, { algorithm: 'RS256' });

// If you need sensitive data, store it server-side
// and only include a reference ID in the JWT
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement secure JWT handling",
            "steps": [
                "1. Use strong algorithms (RS256, ES256)",
                "2. Always verify signatures",
                "3. Validate all claims (exp, iss, aud)",
                "4. Don't store sensitive data in JWT payload"
            ]
        })
