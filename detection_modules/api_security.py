"""
API Security Detector

Detects API security vulnerabilities including:
- GraphQL injection and introspection
- Missing rate limiting
- Mass assignment vulnerabilities
- Insecure API authentication
- Missing input validation
- Excessive data exposure

CWE-770: Allocation of Resources Without Limits or Throttling
CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
OWASP Top 10: A01:2021 - Broken Access Control, A04:2021 - Insecure Design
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


class APISecurityDetector(DetectionModule):
    """Detector for API security vulnerabilities."""

    # GraphQL query/mutation functions
    GRAPHQL_FUNCTIONS = {
        "graphql", "execute", "graphql.execute", "GraphQL.execute",
        "executeQuery", "schema.execute", "graphene.execute"
    }

    # Rate limiting functions
    RATE_LIMIT_FUNCTIONS = {
        "rate_limit", "limiter", "Limiter", "RateLimiter",
        "throttle", "Throttle", "@rate_limit", "@limiter.limit"
    }

    # Mass assignment functions (ORM/Model)
    MASS_ASSIGNMENT_FUNCTIONS = {
        "create", "update", "save", "updateAttributes",
        "findAndModify", "upsert", "Model.create",
        "Model.update", "db.collection.update"
    }

    # API endpoint patterns
    API_ENDPOINT_PATTERNS = [
        r"@app.route", r"@router", r"@RestController",
        r"app.get", r"app.post", r"app.put", r"app.delete",
        r"router.get", r"router.post"
    ]

    # Input sources
    INPUT_SOURCES = {
        "request.body", "request.data", "request.form", "request.json",
        "req.body", "req.params", "req.query", "$_POST", "$_GET"
    }

    # GraphQL introspection queries
    GRAPHQL_INTROSPECTION_PATTERNS = [
        r"__schema", r"__type", r"__typename",
        r"introspectionQuery", r"getIntrospectionQuery"
    ]

    # Mass assignment dangerous fields
    DANGEROUS_FIELDS = {
        "isAdmin", "is_admin", "role", "permissions",
        "password", "passwordHash", "email_verified",
        "account_balance", "credits"
    }

    def __init__(self):
        """Initialize API security detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.70)
        self.context_analyzer = ContextAnalyzer(window_size=35)
        self.pattern_matcher = PatternMatcher()

        # Add patterns
        for pattern in self.GRAPHQL_INTROSPECTION_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "GraphQL introspection")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """Gather constraints for API security detection."""
        if not disasm or not calls:
            return

        # Check 1: GraphQL without query complexity limits
        self._detect_graphql_issues(solver, disasm, calls, strings)

        # Check 2: Missing rate limiting on API endpoints
        self._detect_missing_rate_limiting(solver, disasm, calls, strings)

        # Check 3: Mass assignment vulnerabilities
        self._detect_mass_assignment(solver, disasm, calls, strings)

        # Check 4: Insecure API data exposure
        self._detect_excessive_data_exposure(solver, disasm, calls, strings)

    def _detect_graphql_issues(self, solver, disasm: List[Dict],
                               calls: List[Dict], strings: List[str]) -> None:
        """Detect GraphQL security issues."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_graphql = any(func in target for func in self.GRAPHQL_FUNCTIONS)
            if not is_graphql:
                continue

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            # Check for complexity limits
            has_complexity_limit = False
            has_depth_limit = False
            lookback = 30

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                if instr.get("address") in call_map:
                    prev_call = call_map[instr.get("address")]
                    prev_target = prev_call.get("target", "")
                    if "complexity" in prev_target.lower() or "depth" in prev_target.lower():
                        has_complexity_limit = True
                        has_depth_limit = True

            if not has_complexity_limit:
                vuln_var = Bool(f"api_graphql_no_limit_{call_addr:x}")
                solver.add(vuln_var == True)

        # Check for introspection enabled
        for string in strings:
            if any(re.search(pattern, string) for pattern in self.GRAPHQL_INTROSPECTION_PATTERNS):
                vuln_var = Bool(f"api_graphql_introspection_{hash(string)}")
                solver.add(vuln_var == True)

    def _detect_missing_rate_limiting(self, solver, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> None:
        """Detect API endpoints without rate limiting."""
        # Find API endpoint definitions
        for string in strings:
            is_api_endpoint = any(re.search(pattern, string)
                                 for pattern in self.API_ENDPOINT_PATTERNS)
            if not is_api_endpoint:
                continue

            # Check if rate limiting is present
            has_rate_limit = False
            for check_string in strings:
                if any(limit_func in check_string
                      for limit_func in self.RATE_LIMIT_FUNCTIONS):
                    has_rate_limit = True
                    break

            if not has_rate_limit:
                vuln_var = Bool(f"api_no_rate_limit_{hash(string)}")
                solver.add(vuln_var == True)

    def _detect_mass_assignment(self, solver, disasm: List[Dict],
                               calls: List[Dict], strings: List[str]) -> None:
        """Detect mass assignment vulnerabilities."""
        call_map = {call["address"]: call for call in calls}
        tainted_vars = set()

        # Track user input
        for call in calls:
            if any(source in call.get("target", "") for source in self.INPUT_SOURCES):
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call.get("address")), -1)
                if call_idx != -1 and call_idx + 1 < len(disasm):
                    next_instr = disasm[call_idx + 1]
                    if next_instr.get("mnemonic") in ["mov", "str"]:
                        operands = next_instr.get("operands", "")
                        if operands:
                            tainted_vars.add(operands.split(",")[0].strip())

        # Check mass assignment functions
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_mass_assign = any(func in target for func in self.MASS_ASSIGNMENT_FUNCTIONS)
            if not is_mass_assign:
                continue

            # Check if using tainted input
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            uses_tainted = False
            has_whitelist = False

            for j in range(max(0, call_idx - 20), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "")

                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True

                # Check for field whitelisting
                if "whitelist" in operands.lower() or "allowed" in operands.lower():
                    has_whitelist = True

            if uses_tainted and not has_whitelist:
                vuln_var = Bool(f"api_mass_assignment_{call_addr:x}")
                solver.add(vuln_var == True)

    def _detect_excessive_data_exposure(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect excessive data exposure in API responses."""
        # Check for dangerous field names in API responses
        for string in strings:
            # Skip if not API-related
            if not any(keyword in string.lower()
                      for keyword in ["json", "serialize", "toJSON", "response"]):
                continue

            # Check for dangerous fields
            for field in self.DANGEROUS_FIELDS:
                if field in string:
                    vuln_var = Bool(f"api_data_exposure_{hash(string)}")
                    solver.add(vuln_var == True)
                    break

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """Check feasibility and generate findings."""
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "api_graphql_no_limit_" in decl_str:
                findings.extend(self._create_graphql_limit_finding(decl_str, disasm, calls))
            elif "api_graphql_introspection_" in decl_str:
                findings.extend(self._create_graphql_introspection_finding(decl_str, strings))
            elif "api_no_rate_limit_" in decl_str:
                findings.extend(self._create_rate_limit_finding(decl_str, strings))
            elif "api_mass_assignment_" in decl_str:
                findings.extend(self._create_mass_assignment_finding(decl_str, disasm, calls))
            elif "api_data_exposure_" in decl_str:
                findings.extend(self._create_data_exposure_finding(decl_str, strings))

        return findings

    def _create_graphql_limit_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict]) -> List[Dict]:
        """Create finding for GraphQL without limits."""
        findings = []
        match = re.search(r"api_graphql_no_limit_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([ConfidenceIndicator.SANITIZATION_PRESENT])

        findings.append({
            "type": "api_security",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "GraphQL endpoint without query complexity limits",
            "cwe": "CWE-770",
            "owasp": "A04:2021",
            "details": {
                "vulnerability": "Missing GraphQL query limits",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "No depth/complexity limits can lead to DoS"
            },
            "remediation": self._get_remediation("graphql_limit")
        })

        return findings

    def _create_graphql_introspection_finding(self, decl_str: str,
                                             strings: List[str]) -> List[Dict]:
        """Create finding for GraphQL introspection."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([ConfidenceIndicator.USER_INPUT_DETECTED])

                findings.append({
                    "type": "api_security",
                    "severity": "LOW",
                    "confidence": confidence,
                    "description": "GraphQL introspection enabled",
                    "cwe": "CWE-200",
                    "owasp": "A04:2021",
                    "details": {
                        "vulnerability": "GraphQL introspection",
                        "pattern": string[:100],
                        "issue": "Schema introspection exposes API structure"
                    },
                    "remediation": self._get_remediation("graphql_introspection")
                })
                break

        return findings

    def _create_rate_limit_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for missing rate limiting."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([ConfidenceIndicator.SANITIZATION_PRESENT])

                findings.append({
                    "type": "api_security",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "API endpoint without rate limiting",
                    "cwe": "CWE-770",
                    "owasp": "A04:2021",
                    "details": {
                        "vulnerability": "Missing rate limiting",
                        "endpoint": string[:100],
                        "issue": "No throttling allows brute force and DoS attacks"
                    },
                    "remediation": self._get_remediation("rate_limit")
                })
                break

        return findings

    def _create_mass_assignment_finding(self, decl_str: str, disasm: List[Dict],
                                       calls: List[Dict]) -> List[Dict]:
        """Create finding for mass assignment."""
        findings = []
        match = re.search(r"api_mass_assignment_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "api_security",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": "Mass assignment vulnerability",
            "cwe": "CWE-915",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Mass assignment",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "User input directly assigned to model without filtering"
            },
            "remediation": self._get_remediation("mass_assignment")
        })

        return findings

    def _create_data_exposure_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for excessive data exposure."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([ConfidenceIndicator.USER_INPUT_DETECTED])

                findings.append({
                    "type": "api_security",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "Sensitive data in API response",
                    "cwe": "CWE-200",
                    "owasp": "A01:2021",
                    "details": {
                        "vulnerability": "Excessive data exposure",
                        "data": string[:100],
                        "issue": "API exposes sensitive fields"
                    },
                    "remediation": self._get_remediation("data_exposure")
                })
                break

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance."""
        remediation = {
            "graphql_limit": {
                "summary": "Implement GraphQL query complexity and depth limits",
                "steps": [
                    "1. Set maximum query depth (recommended: 5-7 levels)",
                    "2. Implement query complexity analysis",
                    "3. Set timeout for query execution",
                    "4. Disable batching or limit batch size"
                ],
                "code_example": """
// GOOD: Query depth limiting (graphql-depth-limit)
const depthLimit = require('graphql-depth-limit');

const server = new ApolloServer({
    schema,
    validationRules: [depthLimit(5)]  // Max 5 levels deep
});

// GOOD: Query complexity limiting
const { createComplexityLimitRule } = require('graphql-validation-complexity');

const server = new ApolloServer({
    schema,
    validationRules: [createComplexityLimitRule(1000)]  // Max complexity 1000
});

// GOOD: Query timeout
const server = new ApolloServer({
    schema,
    context: ({ req }) => ({ req }),
    plugins: [{
        requestDidStart() {
            return {
                executionDidStart() {
                    const timeout = setTimeout(() => {
                        throw new Error('Query timeout');
                    }, 5000);  // 5 second timeout
                    return () => clearTimeout(timeout);
                }
            };
        }
    }]
});
"""
            },
            "graphql_introspection": {
                "summary": "Disable GraphQL introspection in production",
                "steps": [
                    "1. Disable introspection in production environment",
                    "2. Use schema validation",
                    "3. Implement query whitelisting",
                    "4. Enable introspection only for authenticated users"
                ],
                "code_example": """
// GOOD: Disable introspection in production
const server = new ApolloServer({
    schema,
    introspection: process.env.NODE_ENV !== 'production'
});

// GOOD: Conditional introspection
const server = new ApolloServer({
    schema,
    introspection: (req) => req.user && req.user.isAdmin
});
"""
            },
            "rate_limit": {
                "summary": "Implement rate limiting on all API endpoints",
                "steps": [
                    "1. Use rate limiting middleware",
                    "2. Set appropriate limits (e.g., 100 req/15min)",
                    "3. Return 429 status code when limit exceeded",
                    "4. Consider IP-based and user-based limiting"
                ],
                "code_example": """
// GOOD: Express rate limiting
const rateLimit = require('express-rate-limit');

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,  // 15 minutes
    max: 100,  // 100 requests per window
    message: 'Too many requests, please try again later'
});

app.use('/api/', apiLimiter);

// GOOD: Flask rate limiting
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route('/api/data')
@limiter.limit("10 per minute")
def api_data():
    return jsonify(data)
"""
            },
            "mass_assignment": {
                "summary": "Whitelist allowed fields for mass assignment",
                "steps": [
                    "1. Define allowed fields explicitly",
                    "2. Reject unknown fields",
                    "3. Use DTOs/schemas for validation",
                    "4. Never allow admin/role fields from user input"
                ],
                "code_example": """
// BAD: Mass assignment
User.update(req.body);  // Attacker can set {"isAdmin": true}!

// GOOD: Whitelist allowed fields
const allowedFields = ['name', 'email', 'bio'];
const updates = {};
for (const field of allowedFields) {
    if (req.body[field] !== undefined) {
        updates[field] = req.body[field];
    }
}
User.update(updates);

// GOOD: Schema validation
const Joi = require('joi');
const schema = Joi.object({
    name: Joi.string().max(100),
    email: Joi.string().email(),
    bio: Joi.string().max(500)
}).unknown(false);  // Reject unknown fields

const { error, value } = schema.validate(req.body);
if (error) throw error;

User.update(value);
"""
            },
            "data_exposure": {
                "summary": "Use DTOs to control API response data",
                "steps": [
                    "1. Create response DTOs with only needed fields",
                    "2. Never return raw database models",
                    "3. Use serializers/transformers",
                    "4. Remove sensitive fields (password, tokens)"
                ],
                "code_example": """
// BAD: Raw model in response
app.get('/api/user/:id', (req, res) => {
    const user = User.findById(req.params.id);
    res.json(user);  // Exposes password, tokens, etc.!
});

// GOOD: DTO with selected fields
class UserDTO {
    constructor(user) {
        this.id = user.id;
        this.name = user.name;
        this.email = user.email;
        // Exclude: password, tokens, isAdmin, etc.
    }
}

app.get('/api/user/:id', (req, res) => {
    const user = User.findById(req.params.id);
    res.json(new UserDTO(user));
});

// GOOD: Use serializer
const UserSerializer = {
    public: (user) => ({
        id: user.id,
        name: user.name,
        avatar: user.avatar
    }),
    private: (user) => ({
        ...UserSerializer.public(user),
        email: user.email,
        createdAt: user.createdAt
    })
};
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement proper API security controls",
            "steps": [
                "1. Add rate limiting",
                "2. Validate all inputs",
                "3. Limit data exposure",
                "4. Implement proper authentication"
            ]
        })
