"""
NoSQL Injection Detector

Detects NoSQL injection vulnerabilities including:
- MongoDB injection (operator injection, JavaScript injection)
- Redis command injection
- Elasticsearch injection
- CouchDB injection
- Unsafe query construction
- Missing input validation

CWE-943: Improper Neutralization of Special Elements in Data Query Logic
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


class NoSQLInjectionDetector(DetectionModule):
    """Detector for NoSQL injection vulnerabilities."""

    # NoSQL database query functions
    NOSQL_QUERY_FUNCTIONS = {
        # MongoDB
        "find", "findOne", "findById", "update", "updateOne", "updateMany",
        "remove", "deleteOne", "deleteMany", "aggregate", "count",
        "db.collection.find", "Model.find", "collection.find",
        # Redis
        "redis.get", "redis.set", "redis.eval", "redis.hget",
        "redis.sadd", "redis.execute_command", "EVAL", "EVALSHA",
        # Elasticsearch
        "search", "client.search", "es.search", "query",
        # CouchDB
        "db.view", "db.get", "db.find",
        # General
        "exec", "execute", "query", "run"
    }

    # Dangerous MongoDB operators
    MONGODB_OPERATORS = [
        "$where", "$regex", "$ne", "$gt", "$gte", "$lt", "$lte",
        "$in", "$nin", "$or", "$and", "$not", "$nor",
        "$exists", "$type", "$expr", "$jsonSchema"
    ]

    # Input sources for taint tracking
    INPUT_SOURCES = {
        # HTTP
        "getParameter", "getInputStream", "getReader", "req.body",
        "request.body", "request.data", "request.form", "request.query",
        "$_POST", "$_GET", "$_REQUEST", "req.params", "req.query",
        # JSON parsing
        "JSON.parse", "json.loads", "json_decode",
        # User input
        "input", "readLine", "Scanner.nextLine"
    }

    # NoSQL injection attack patterns
    INJECTION_PATTERNS = [
        # MongoDB operators in strings
        r"\$where",
        r"\$ne",
        r"\$gt",
        r"\$regex",
        r"\$or.*\[",
        r"\$and.*\[",
        # JavaScript injection (MongoDB $where)
        r"this\.",
        r"function\s*\(",
        r"return\s+",
        # Redis command injection
        r"EVAL\s+",
        r"SCRIPT\s+",
        r"CONFIG\s+SET",
        r"FLUSHALL",
        r"FLUSHDB",
        # General injection
        r"['\"].*[\|\&\;]",  # Command separators
        r"//.*comment",  # Comment injection
    ]

    # Safe validation functions
    VALIDATION_FUNCTIONS = {
        "validate", "sanitize", "escape", "isValid",
        "checkInput", "validateInput", "filter",
        "ObjectId.isValid", "mongoose.Types.ObjectId.isValid"
    }

    # Safe query builders
    SAFE_QUERY_BUILDERS = {
        "QueryBuilder", "Criteria", "mongoose.Query",
        "PreparedStatement", "ParameterizedQuery"
    }

    def __init__(self):
        """Initialize NoSQL injection detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=35)
        self.pattern_matcher = PatternMatcher()

        # Add injection patterns
        for pattern in self.INJECTION_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "NoSQL injection pattern")

        # Add safe builders as negative patterns
        for builder in self.SAFE_QUERY_BUILDERS:
            self.pattern_matcher.add_negative_pattern(
                re.escape(builder), f"Safe query builder: {builder}")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for NoSQL injection detection.

        Phase 1: Identify potential NoSQL injection vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: User input in NoSQL queries without validation
        self._detect_tainted_nosql_queries(solver, disasm, calls, strings)

        # Check 2: MongoDB operator injection
        self._detect_mongodb_operator_injection(solver, disasm, calls, strings)

        # Check 3: Redis command injection
        self._detect_redis_command_injection(solver, disasm, calls, strings)

        # Check 4: NoSQL injection patterns in strings
        self._detect_injection_patterns(solver, strings)

        # Check 5: Dynamic query construction
        self._detect_dynamic_query_construction(solver, disasm, calls, strings)

    def _detect_tainted_nosql_queries(self, solver, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> None:
        """Detect user input flowing to NoSQL queries without validation."""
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
                            logger.debug(f"Tainted var: {dest_var}")

        # Step 2: Check if tainted data flows to NoSQL queries
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_nosql_query = any(func in target for func in self.NOSQL_QUERY_FUNCTIONS)

            if not is_nosql_query:
                continue

            # Check if arguments use tainted data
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

                # Check for tainted variable usage
                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True

                # Check for validation function
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(valid in prev_target for valid in self.VALIDATION_FUNCTIONS):
                        has_validation = True

            if uses_tainted and not has_validation:
                vuln_var = Bool(f"nosql_tainted_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Tainted NoSQL query at {call_addr:#x}: {target}")

    def _detect_mongodb_operator_injection(self, solver, disasm: List[Dict],
                                          calls: List[Dict], strings: List[str]) -> None:
        """Detect MongoDB operator injection vulnerabilities."""
        # Check strings for MongoDB operators
        for string in strings:
            # Check if string contains MongoDB operators
            has_operator = any(op in string for op in self.MONGODB_OPERATORS)

            if not has_operator:
                continue

            # Check if this looks like user-controlled input
            # Indicators: JSON parsing, request handling, etc.
            user_controlled_indicators = [
                "req.", "request.", "$_", "JSON.parse",
                "json.loads", "getParameter"
            ]

            likely_user_controlled = any(indicator in string
                                        for indicator in user_controlled_indicators)

            if likely_user_controlled:
                vuln_var = Bool(f"nosql_mongodb_op_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"MongoDB operator injection: {string[:50]}")

        # Also check for operator injection in query construction
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check for MongoDB find/update/etc.
            is_mongodb = any(func in target for func in ["find", "update", "delete", "aggregate"])

            if not is_mongodb:
                continue

            # Look for operator usage before the call
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            lookback = 20
            has_operator = False

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                # Check for operator strings
                if any(op.replace("$", "") in operands for op in self.MONGODB_OPERATORS):
                    has_operator = True
                    break

            if has_operator:
                vuln_var = Bool(f"nosql_mongodb_query_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"MongoDB operator in query at {call_addr:#x}")

    def _detect_redis_command_injection(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect Redis command injection vulnerabilities."""
        # Dangerous Redis commands
        dangerous_commands = [
            "EVAL", "EVALSHA", "SCRIPT", "CONFIG", "FLUSHALL",
            "FLUSHDB", "SHUTDOWN", "DEBUG", "MIGRATE"
        ]

        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a Redis command execution
            is_redis = any(redis in target.lower()
                         for redis in ["redis.eval", "redis.execute", "redis.script"])

            if not is_redis:
                continue

            # Check for user input in the command
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            lookback = 20
            has_user_input = False

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    # Check for input sources
                    if any(source in prev_target for source in self.INPUT_SOURCES):
                        has_user_input = True
                        break

            if has_user_input:
                vuln_var = Bool(f"nosql_redis_injection_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Redis command injection at {call_addr:#x}")

        # Also check strings for dangerous Redis commands
        for string in strings:
            if any(cmd in string.upper() for cmd in dangerous_commands):
                vuln_var = Bool(f"nosql_redis_cmd_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"Dangerous Redis command: {string[:50]}")

    def _detect_injection_patterns(self, solver, strings: List[str]) -> None:
        """Detect NoSQL injection attack patterns in strings."""
        for string in strings:
            # Check for injection patterns
            matches = self.pattern_matcher.match(string)

            if matches:
                vuln_var = Bool(f"nosql_injection_pattern_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"NoSQL injection pattern: {string[:50]}")

    def _detect_dynamic_query_construction(self, solver, disasm: List[Dict],
                                          calls: List[Dict], strings: List[str]) -> None:
        """Detect dynamically constructed NoSQL queries."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_nosql_query = any(func in target for func in self.NOSQL_QUERY_FUNCTIONS)

            if not is_nosql_query:
                continue

            # Check for string building operations before the call
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            string_building_count = 0
            uses_safe_builder = False
            lookback = 20

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")
                mnemonic = instr.get("mnemonic", "")

                # Count string operations
                if mnemonic in ["mov", "movl", "movq", "strcat", "strcpy"]:
                    string_building_count += 1

                # Check for safe query builder
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(builder in prev_target for builder in self.SAFE_QUERY_BUILDERS):
                        uses_safe_builder = True

            # Dynamic construction without safe builder
            if string_building_count >= 3 and not uses_safe_builder:
                vuln_var = Bool(f"nosql_dynamic_query_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Dynamic NoSQL query at {call_addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for NoSQL injection.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "nosql_tainted_" in decl_str:
                findings.extend(self._create_tainted_finding(
                    decl_str, disasm, calls))

            elif "nosql_mongodb_op_" in decl_str or "nosql_mongodb_query_" in decl_str:
                findings.extend(self._create_mongodb_finding(
                    decl_str, disasm, calls, strings))

            elif "nosql_redis_injection_" in decl_str or "nosql_redis_cmd_" in decl_str:
                findings.extend(self._create_redis_finding(
                    decl_str, disasm, calls, strings))

            elif "nosql_injection_pattern_" in decl_str:
                findings.extend(self._create_pattern_finding(
                    decl_str, strings))

            elif "nosql_dynamic_query_" in decl_str:
                findings.extend(self._create_dynamic_finding(
                    decl_str, disasm, calls))

        return findings

    def _create_tainted_finding(self, decl_str: str, disasm: List[Dict],
                               calls: List[Dict]) -> List[Dict]:
        """Create finding for tainted NoSQL query."""
        findings = []

        match = re.search(r"nosql_tainted_([0-9a-f]+)", decl_str)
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
            "type": "nosql_injection",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"User input in NoSQL query without validation in '{target}'",
            "cwe": "CWE-943",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "NoSQL injection",
                "function": target,
                "issue": "User-controlled data used in NoSQL query without sanitization"
            },
            "remediation": self._get_remediation("tainted", target)
        })

        return findings

    def _create_mongodb_finding(self, decl_str: str, disasm: List[Dict],
                               calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for MongoDB operator injection."""
        findings = []

        if "nosql_mongodb_op_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    confidence = self.confidence_calc.calculate([
                        ConfidenceIndicator.TAINT_CONFIRMED,
                        ConfidenceIndicator.MULTIPLE_INDICATORS
                    ])

                    findings.append({
                        "type": "nosql_injection",
                        "severity": "HIGH",
                        "confidence": confidence,
                        "description": "MongoDB operator injection detected",
                        "cwe": "CWE-943",
                        "owasp": "A03:2021",
                        "details": {
                            "vulnerability": "MongoDB operator injection",
                            "pattern": string[:100],
                            "issue": "User input can control MongoDB query operators"
                        },
                        "remediation": self._get_remediation("mongodb_operator")
                    })
                    break

        elif "nosql_mongodb_query_" in decl_str:
            match = re.search(r"nosql_mongodb_query_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "nosql_injection",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "address": addr,
                    "description": "MongoDB query with operator injection risk",
                    "cwe": "CWE-943",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "MongoDB operator injection",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "Query uses MongoDB operators without input validation"
                    },
                    "remediation": self._get_remediation("mongodb_operator")
                })

        return findings

    def _create_redis_finding(self, decl_str: str, disasm: List[Dict],
                             calls: List[Dict], strings: List[str]) -> List[Dict]:
        """Create finding for Redis command injection."""
        findings = []

        if "nosql_redis_injection_" in decl_str:
            match = re.search(r"nosql_redis_injection_([0-9a-f]+)", decl_str)
            if match:
                addr = int(match.group(1), 16)
                call = next((c for c in calls if c.get("address") == addr), None)

                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED,
                    ConfidenceIndicator.USER_INPUT_DETECTED
                ])

                findings.append({
                    "type": "nosql_injection",
                    "severity": "CRITICAL",
                    "confidence": confidence,
                    "address": addr,
                    "description": "Redis command injection detected",
                    "cwe": "CWE-943",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "Redis command injection",
                        "function": call.get("target", "unknown") if call else "unknown",
                        "issue": "User input in Redis EVAL/SCRIPT command can execute arbitrary Redis commands"
                    },
                    "remediation": self._get_remediation("redis")
                })

        elif "nosql_redis_cmd_" in decl_str:
            for string in strings:
                if str(hash(string)) in decl_str:
                    confidence = self.confidence_calc.calculate([
                        ConfidenceIndicator.TAINT_CONFIRMED
                    ])

                    findings.append({
                        "type": "nosql_injection",
                        "severity": "HIGH",
                        "confidence": confidence,
                        "description": "Dangerous Redis command detected",
                        "cwe": "CWE-943",
                        "owasp": "A03:2021",
                        "details": {
                            "vulnerability": "Dangerous Redis command",
                            "command": string[:100],
                            "issue": "Use of dangerous Redis commands (EVAL, CONFIG, FLUSH)"
                        },
                        "remediation": self._get_remediation("redis")
                    })
                    break

        return findings

    def _create_pattern_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for NoSQL injection pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "nosql_injection",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "NoSQL injection pattern detected",
                    "cwe": "CWE-943",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "NoSQL injection pattern",
                        "pattern": string[:100],
                        "issue": "String contains NoSQL injection metacharacters"
                    },
                    "remediation": self._get_remediation("pattern")
                })
                break

        return findings

    def _create_dynamic_finding(self, decl_str: str, disasm: List[Dict],
                               calls: List[Dict]) -> List[Dict]:
        """Create finding for dynamic NoSQL query."""
        findings = []

        match = re.search(r"nosql_dynamic_query_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "nosql_injection",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Dynamically constructed NoSQL query",
            "cwe": "CWE-943",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Dynamic NoSQL query",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Query built at runtime without safe query builder"
            },
            "remediation": self._get_remediation("dynamic")
        })

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "tainted": {
                "summary": "Validate and sanitize all user input in NoSQL queries",
                "steps": [
                    "1. Use parameterized queries or safe query builders",
                    "2. Validate input types (e.g., ObjectId validation)",
                    "3. Sanitize special characters and operators",
                    "4. Use whitelist validation for allowed values"
                ],
                "code_example": f"""
// BAD: User input directly in query
const userId = req.params.id;
db.users.find({{ _id: userId }});  // Vulnerable!

// BAD: MongoDB operator injection
const filter = JSON.parse(req.body.filter);
db.users.find(filter);  // Attacker can inject {{"$ne": null}}!

// GOOD: Validate ObjectId (MongoDB)
const mongoose = require('mongoose');
const userId = req.params.id;

if (!mongoose.Types.ObjectId.isValid(userId)) {{
    throw new Error('Invalid ID');
}}

db.users.findById(userId);  // Safe

// GOOD: Whitelist allowed operators
const allowedOperators = ['$eq', '$in'];
const filter = req.body.filter;

Object.keys(filter).forEach(key => {{
    if (key.startsWith('$') && !allowedOperators.includes(key)) {{
        throw new Error('Invalid operator: ' + key);
    }}
}});

db.users.find(filter);

// GOOD: Use safe query builder
const User = mongoose.model('User');
User.find()
    .where('name').equals(req.query.name)  // Automatically sanitized
    .where('age').gt(req.query.minAge)
    .exec();

// Python (PyMongo) - GOOD
from bson.objectid import ObjectId

user_id = request.args.get('id')

# Validate ObjectId
if not ObjectId.is_valid(user_id):
    abort(400, 'Invalid ID')

db.users.find_one({{'_id': ObjectId(user_id)}})
"""
            },
            "mongodb_operator": {
                "summary": "Prevent MongoDB operator injection",
                "steps": [
                    "1. Never accept raw objects from user input",
                    "2. Validate that input doesn't contain $ operators",
                    "3. Use schema validation",
                    "4. Whitelist allowed query operators"
                ],
                "code_example": """
// Attack example:
// Attacker sends: {"username": {"$ne": null}, "password": {"$ne": null}}
// This bypasses authentication!

// BAD: Accepting raw JSON from user
app.post('/login', (req, res) => {
    const credentials = req.body;  // {username: {...}, password: {...}}
    db.users.findOne(credentials);  // Vulnerable to operator injection!
});

// GOOD: Explicitly construct query
app.post('/login', (req, res) => {
    const username = String(req.body.username);  // Force to string
    const password = String(req.body.password);

    db.users.findOne({
        username: username,  // No operators possible
        password: hashPassword(password)
    });
});

// GOOD: Strip $ operators from user input
function sanitizeQuery(obj) {
    if (typeof obj !== 'object' || obj === null) return obj;

    const sanitized = {};
    for (const key in obj) {
        // Remove keys starting with $
        if (key.startsWith('$')) {
            throw new Error('Invalid query: operators not allowed');
        }
        sanitized[key] = typeof obj[key] === 'object'
            ? sanitizeQuery(obj[key])
            : obj[key];
    }
    return sanitized;
}

const userInput = sanitizeQuery(req.body.filter);
db.collection.find(userInput);

// GOOD: Use mongoose schema with strict mode
const userSchema = new mongoose.Schema({
    username: { type: String, required: true },
    email: { type: String, required: true }
}, { strict: 'throw' });  // Reject undefined fields

// This will throw error on operator injection
User.find(req.body.filter);
"""
            },
            "redis": {
                "summary": "Avoid Redis EVAL with user input",
                "steps": [
                    "1. Never use EVAL/EVALSHA with user-controlled input",
                    "2. Use predefined Lua scripts with script hashing",
                    "3. Validate all Redis commands",
                    "4. Use Redis ACLs to restrict dangerous commands"
                ],
                "code_example": """
// BAD: User input in EVAL
const userScript = req.body.script;
redis.eval(userScript);  // RCE!

// BAD: User input in command
const key = req.query.key;
redis.eval(`return redis.call('GET', '${key}')`, 0);  // Injection!

// GOOD: Predefined scripts only
const ALLOWED_SCRIPTS = {
    'increment': 'return redis.call("INCR", KEYS[1])',
    'get': 'return redis.call("GET", KEYS[1])'
};

const scriptName = req.body.script;
if (!ALLOWED_SCRIPTS[scriptName]) {
    throw new Error('Invalid script');
}

redis.eval(ALLOWED_SCRIPTS[scriptName], 1, 'mykey');

// GOOD: Use SCRIPT LOAD and EVALSHA
// 1. Load script once
const sha = await redis.script('LOAD', 'return redis.call("GET", KEYS[1])');

// 2. Execute by hash (not user-controllable)
const key = req.query.key;  // Can be user input
redis.evalsha(sha, 1, key);  // Safe - script is predefined

// GOOD: Validate and whitelist Redis commands
const ALLOWED_COMMANDS = ['GET', 'SET', 'INCR', 'DECR'];

const command = req.body.command.toUpperCase();
if (!ALLOWED_COMMANDS.includes(command)) {
    throw new Error('Command not allowed');
}

// Use Redis ACLs (Redis 6+)
// Configure in redis.conf:
// user webapp on >password ~keys:* +get +set +incr -eval -script
"""
            },
            "pattern": {
                "summary": "Sanitize NoSQL injection metacharacters",
                "steps": [
                    "1. Detect and reject suspicious patterns",
                    "2. Escape special characters",
                    "3. Validate input format",
                    "4. Use type coercion"
                ],
                "code_example": """
// Input validation
function validateNoSQLInput(input) {
    // Reject if contains operators
    if (typeof input === 'string' && input.includes('$')) {
        throw new Error('Invalid input: $ not allowed');
    }

    // Reject objects with operators
    if (typeof input === 'object') {
        for (const key in input) {
            if (key.startsWith('$')) {
                throw new Error('Invalid input: operators not allowed');
            }
            validateNoSQLInput(input[key]);  // Recursive check
        }
    }

    return input;
}

// Use type coercion
const age = parseInt(req.query.age, 10);  // Force to number
if (isNaN(age)) {
    throw new Error('Age must be a number');
}

db.users.find({ age: age });  // Safe - guaranteed to be number
"""
            },
            "dynamic": {
                "summary": "Use safe query builders instead of string concatenation",
                "steps": [
                    "1. Use ORM/ODM query builders",
                    "2. Avoid building queries from strings",
                    "3. Use method chaining for complex queries",
                    "4. Validate dynamic parts against whitelist"
                ],
                "code_example": """
// BAD: String concatenation
let query = '{"username": "' + username + '"}';
db.users.find(JSON.parse(query));  // Injection possible!

// GOOD: Use Mongoose query builder
const User = mongoose.model('User');

let query = User.find();

if (req.query.name) {
    query = query.where('name').equals(req.query.name);
}

if (req.query.minAge) {
    query = query.where('age').gte(parseInt(req.query.minAge));
}

query.exec();

// GOOD: Build query object safely
const filter = {};

if (req.query.username) {
    filter.username = String(req.query.username);  // Type coercion
}

if (req.query.active !== undefined) {
    filter.active = Boolean(req.query.active);
}

db.users.find(filter);  // Safe - no operators possible

// GOOD: Whitelist for dynamic fields
const ALLOWED_FIELDS = ['name', 'email', 'age'];
const field = req.query.sortBy;

if (!ALLOWED_FIELDS.includes(field)) {
    throw new Error('Invalid sort field');
}

const sort = {};
sort[field] = 1;  // Safe - field is whitelisted
db.users.find().sort(sort);
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Use parameterized queries and input validation",
            "steps": [
                "1. Validate all user input",
                "2. Use safe query builders",
                "3. Whitelist allowed operators",
                "4. Type coercion for primitives"
            ]
        })
