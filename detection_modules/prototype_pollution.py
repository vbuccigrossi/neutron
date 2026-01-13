"""
Prototype Pollution Detector

Detects prototype pollution vulnerabilities including:
- Unsafe object merging (Object.assign, merge, extend)
- Property assignment with user-controlled keys
- JSON.parse with __proto__ or constructor.prototype
- Clone operations vulnerable to pollution
- Lodash merge vulnerabilities

CWE-1321: Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')
OWASP Top 10: A03:2021 - Injection, A08:2021 - Software and Data Integrity Failures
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


class PrototypePollutionDetector(DetectionModule):
    """Detector for prototype pollution vulnerabilities."""

    # Vulnerable merge/extend functions
    VULNERABLE_MERGE_FUNCTIONS = {
        "Object.assign", "_.merge", "_.extend", "_.defaults",
        "$.extend", "merge", "extend", "deepExtend", "assign",
        "lodash.merge", "hoek.merge", "merge-deep", "defaults-deep"
    }

    # Property access patterns
    DANGEROUS_PROPERTY_PATTERNS = [
        r"__proto__", r"constructor\.prototype",
        r"prototype\.", r"\['__proto__'\]",
        r"\[\"__proto__\"\]", r"\['constructor'\]",
        r"\['prototype'\]"
    ]

    # Clone functions (can be vulnerable)
    CLONE_FUNCTIONS = {
        "_.clone", "_.cloneDeep", "clone", "deepClone",
        "JSON.parse", "structuredClone"
    }

    # Input sources
    INPUT_SOURCES = {
        "req.body", "req.query", "req.params", "request.body",
        "JSON.parse", "json.loads", "parseJSON", "readInput"
    }

    # Safe alternatives
    SAFE_FUNCTIONS = {
        "Object.create(null)", "Map", "Set",
        "Object.freeze", "Object.seal"
    }

    def __init__(self):
        """Initialize prototype pollution detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=30)
        self.pattern_matcher = PatternMatcher()

        # Add dangerous patterns
        for pattern in self.DANGEROUS_PROPERTY_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Prototype pollution pattern")

        # Add safe functions as negative patterns
        for func in self.SAFE_FUNCTIONS:
            self.pattern_matcher.add_negative_pattern(
                re.escape(func), f"Safe alternative: {func}")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """Gather constraints for prototype pollution detection."""
        if not disasm or not calls:
            return

        # Check 1: Unsafe object merging with user input
        self._detect_unsafe_merge(solver, disasm, calls, strings)

        # Check 2: Property assignment with user-controlled keys
        self._detect_user_controlled_keys(solver, disasm, calls, strings)

        # Check 3: __proto__ or constructor.prototype in strings
        self._detect_proto_patterns(solver, strings)

        # Check 4: Vulnerable clone operations
        self._detect_unsafe_clone(solver, disasm, calls, strings)

        # Check 5: Recursive merge without depth limit
        self._detect_recursive_merge(solver, disasm, calls, strings)

    def _detect_unsafe_merge(self, solver, disasm: List[Dict],
                            calls: List[Dict], strings: List[str]) -> None:
        """Detect unsafe object merging."""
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

        # Check merge functions
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_merge = any(func in target for func in self.VULNERABLE_MERGE_FUNCTIONS)
            if not is_merge:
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

                # Check for __proto__ filtering
                if "proto" in operands.lower() or "constructor" in operands.lower():
                    has_validation = True

            if uses_tainted and not has_validation:
                vuln_var = Bool(f"proto_unsafe_merge_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Unsafe merge at {call_addr:#x}")

    def _detect_user_controlled_keys(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect property assignment with user-controlled keys."""
        # Look for patterns like obj[userInput] = value
        for i in range(len(disasm) - 3):
            sequence = disasm[i:i+3]

            # Pattern: load user input, use as property key
            has_bracket_access = False
            has_assignment = False

            for instr in sequence:
                operands = instr.get("operands", "")
                mnemonic = instr.get("mnemonic", "")

                if "[" in operands and "]" in operands:
                    has_bracket_access = True

                if mnemonic in ["mov", "str", "movl"] and "=" not in operands:
                    has_assignment = True

            if has_bracket_access and has_assignment:
                addr = sequence[0].get("address")
                vuln_var = Bool(f"proto_user_key_{addr:x}")
                solver.add(vuln_var == True)

    def _detect_proto_patterns(self, solver, strings: List[str]) -> None:
        """Detect __proto__ or constructor.prototype in strings."""
        for string in strings:
            matches = self.pattern_matcher.match(string)
            if matches:
                vuln_var = Bool(f"proto_pattern_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"Prototype pollution pattern: {string[:50]}")

    def _detect_unsafe_clone(self, solver, disasm: List[Dict],
                            calls: List[Dict], strings: List[str]) -> None:
        """Detect vulnerable clone operations."""
        call_map = {call["address"]: call for call in calls}

        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_clone = any(func in target for func in self.CLONE_FUNCTIONS)
            if not is_clone:
                continue

            # Check if cloning user input
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            lookback = 15
            has_user_input = False

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                if instr.get("address") in call_map:
                    prev_call = call_map[instr.get("address")]
                    prev_target = prev_call.get("target", "")

                    if any(source in prev_target for source in self.INPUT_SOURCES):
                        has_user_input = True
                        break

            if has_user_input:
                vuln_var = Bool(f"proto_unsafe_clone_{call_addr:x}")
                solver.add(vuln_var == True)

    def _detect_recursive_merge(self, solver, disasm: List[Dict],
                               calls: List[Dict], strings: List[str]) -> None:
        """Detect recursive merge without depth limit."""
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_merge = any(func in target for func in self.VULNERABLE_MERGE_FUNCTIONS)
            if not is_merge:
                continue

            # Check for recursion and depth limiting
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            has_depth_check = False
            lookback = 25

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()
                mnemonic = instr.get("mnemonic", "")

                # Look for depth counter or limit
                if ("depth" in operands or "level" in operands) and mnemonic in ["cmp", "test"]:
                    has_depth_check = True
                    break

            if not has_depth_check:
                # Also check strings for recursive patterns
                for string in strings:
                    if "recursive" in string.lower() and "merge" in string.lower():
                        vuln_var = Bool(f"proto_recursive_merge_{call_addr:x}")
                        solver.add(vuln_var == True)
                        break

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """Check feasibility and generate findings."""
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "proto_unsafe_merge_" in decl_str:
                findings.extend(self._create_unsafe_merge_finding(decl_str, disasm, calls))
            elif "proto_user_key_" in decl_str:
                findings.extend(self._create_user_key_finding(decl_str, disasm))
            elif "proto_pattern_" in decl_str:
                findings.extend(self._create_pattern_finding(decl_str, strings))
            elif "proto_unsafe_clone_" in decl_str:
                findings.extend(self._create_unsafe_clone_finding(decl_str, disasm, calls))
            elif "proto_recursive_merge_" in decl_str:
                findings.extend(self._create_recursive_merge_finding(decl_str, disasm, calls))

        return findings

    def _create_unsafe_merge_finding(self, decl_str: str, disasm: List[Dict],
                                    calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe merge."""
        findings = []
        match = re.search(r"proto_unsafe_merge_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "prototype_pollution",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Prototype pollution via unsafe merge in '{call.get('target', 'unknown') if call else 'unknown'}'",
            "cwe": "CWE-1321",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Prototype pollution",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "User input merged into object without __proto__ filtering"
            },
            "remediation": self._get_remediation("unsafe_merge")
        })

        return findings

    def _create_user_key_finding(self, decl_str: str, disasm: List[Dict]) -> List[Dict]:
        """Create finding for user-controlled property key."""
        findings = []
        match = re.search(r"proto_user_key_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED
        ])

        findings.append({
            "type": "prototype_pollution",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Property assignment with user-controlled key",
            "cwe": "CWE-1321",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "User-controlled property key",
                "issue": "User input used as object property key without validation"
            },
            "remediation": self._get_remediation("user_key")
        })

        return findings

    def _create_pattern_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for prototype pollution pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "prototype_pollution",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "Prototype pollution pattern detected",
                    "cwe": "CWE-1321",
                    "owasp": "A08:2021",
                    "details": {
                        "vulnerability": "Prototype pollution pattern",
                        "pattern": string[:100],
                        "issue": "Code contains __proto__ or constructor.prototype references"
                    },
                    "remediation": self._get_remediation("pattern")
                })
                break

        return findings

    def _create_unsafe_clone_finding(self, decl_str: str, disasm: List[Dict],
                                    calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe clone."""
        findings = []
        match = re.search(r"proto_unsafe_clone_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "prototype_pollution",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Unsafe clone of user input in '{call.get('target', 'unknown') if call else 'unknown'}'",
            "cwe": "CWE-1321",
            "owasp": "A08:2021",
            "details": {
                "vulnerability": "Unsafe clone operation",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Cloning user input without __proto__ sanitization"
            },
            "remediation": self._get_remediation("unsafe_clone")
        })

        return findings

    def _create_recursive_merge_finding(self, decl_str: str, disasm: List[Dict],
                                       calls: List[Dict]) -> List[Dict]:
        """Create finding for recursive merge without depth limit."""
        findings = []
        match = re.search(r"proto_recursive_merge_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT
        ])

        findings.append({
            "type": "prototype_pollution",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Recursive merge without depth limit",
            "cwe": "CWE-1321",
            "owasp": "A08:2021",
            "details": {
                "vulnerability": "Recursive merge DoS",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Recursive merge can cause stack overflow"
            },
            "remediation": self._get_remediation("recursive")
        })

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance."""
        remediation = {
            "unsafe_merge": {
                "summary": "Filter __proto__ and constructor before merging",
                "steps": [
                    "1. Sanitize user input before merge operations",
                    "2. Use Object.create(null) for objects",
                    "3. Freeze prototypes with Object.freeze",
                    "4. Use Map/Set instead of plain objects"
                ],
                "code_example": """
// BAD: Unsafe merge
const user = {};
Object.assign(user, JSON.parse(req.body));  // Pollution!

// Attack: {"__proto__": {"isAdmin": true}}

// GOOD: Filter dangerous keys
function sanitize(obj) {
    const keys = ['__proto__', 'constructor', 'prototype'];
    for (const key of keys) {
        delete obj[key];
    }
    return obj;
}

const user = {};
Object.assign(user, sanitize(JSON.parse(req.body)));

// BETTER: Use Object.create(null)
const user = Object.create(null);
Object.assign(user, JSON.parse(req.body));  // No prototype to pollute

// BEST: Use Map
const user = new Map();
const data = JSON.parse(req.body);
for (const [key, value] of Object.entries(data)) {
    if (!['__proto__', 'constructor'].includes(key)) {
        user.set(key, value);
    }
}

// Freeze prototypes globally
Object.freeze(Object.prototype);
Object.freeze(Array.prototype);
"""
            },
            "user_key": {
                "summary": "Validate property keys from user input",
                "steps": [
                    "1. Whitelist allowed property names",
                    "2. Reject __proto__, constructor, prototype",
                    "3. Use Map instead of object bracket notation",
                    "4. Validate key format"
                ],
                "code_example": """
// BAD: User-controlled key
const key = req.query.key;
obj[key] = value;  // Can set obj['__proto__']!

// GOOD: Whitelist
const allowedKeys = ['name', 'email', 'age'];
const key = req.query.key;

if (!allowedKeys.includes(key)) {
    throw new Error('Invalid key');
}
obj[key] = value;

// GOOD: Validate format
const key = req.query.key;
if (!/^[a-zA-Z0-9_]+$/.test(key)) {
    throw new Error('Invalid key format');
}
if (['__proto__', 'constructor', 'prototype'].includes(key)) {
    throw new Error('Forbidden key');
}
obj[key] = value;

// BETTER: Use Map
const map = new Map();
map.set(req.query.key, value);  // Safe
"""
            },
            "pattern": {
                "summary": "Avoid using __proto__ and constructor.prototype",
                "steps": [
                    "1. Use Object.getPrototypeOf() instead of __proto__",
                    "2. Use Object.setPrototypeOf() for prototype changes",
                    "3. Avoid constructor.prototype access",
                    "4. Use Object.create() for prototype setup"
                ],
                "code_example": """
// BAD: __proto__ usage
obj.__proto__ = newPrototype;
const proto = obj.__proto__;

// GOOD: Use standard methods
Object.setPrototypeOf(obj, newPrototype);
const proto = Object.getPrototypeOf(obj);

// BAD: constructor.prototype
obj.constructor.prototype.polluted = true;

// GOOD: Avoid prototype modification
// Define methods in class or constructor
"""
            },
            "unsafe_clone": {
                "summary": "Sanitize objects before cloning",
                "steps": [
                    "1. Remove __proto__ before cloning",
                    "2. Use JSON.parse(JSON.stringify()) for simple objects",
                    "3. Implement custom safe clone",
                    "4. Use structuredClone() (modern browsers/Node 17+)"
                ],
                "code_example": """
// BAD: Clone user input
const cloned = _.cloneDeep(userInput);

// GOOD: Sanitize first
function safeClone(obj) {
    const cleaned = JSON.parse(JSON.stringify(obj));
    delete cleaned.__proto__;
    delete cleaned.constructor;
    return cleaned;
}

const cloned = safeClone(userInput);

// GOOD: Use structuredClone (Node 17+)
const cloned = structuredClone(userInput);  // Safe by default

// GOOD: Custom safe deep clone
function deepClone(obj, seen = new WeakSet()) {
    if (obj === null || typeof obj !== 'object') return obj;
    if (seen.has(obj)) throw new Error('Circular reference');

    seen.add(obj);
    const clone = Array.isArray(obj) ? [] : Object.create(null);

    for (const key of Object.keys(obj)) {
        if (['__proto__', 'constructor', 'prototype'].includes(key)) continue;
        clone[key] = deepClone(obj[key], seen);
    }

    return clone;
}
"""
            },
            "recursive": {
                "summary": "Add depth limit to recursive merge",
                "steps": [
                    "1. Set maximum recursion depth (e.g., 10)",
                    "2. Track depth during merge",
                    "3. Throw error if depth exceeded",
                    "4. Use non-recursive alternatives"
                ],
                "code_example": """
// GOOD: Depth-limited merge
function safeMerge(target, source, maxDepth = 10, currentDepth = 0) {
    if (currentDepth > maxDepth) {
        throw new Error('Max merge depth exceeded');
    }

    for (const key of Object.keys(source)) {
        if (['__proto__', 'constructor', 'prototype'].includes(key)) {
            continue;
        }

        if (typeof source[key] === 'object' && source[key] !== null) {
            target[key] = target[key] || {};
            safeMerge(target[key], source[key], maxDepth, currentDepth + 1);
        } else {
            target[key] = source[key];
        }
    }

    return target;
}
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement prototype pollution protection",
            "steps": [
                "1. Filter __proto__, constructor, prototype",
                "2. Use Object.create(null) for plain objects",
                "3. Validate all property keys",
                "4. Use Map/Set instead of plain objects"
            ]
        })
