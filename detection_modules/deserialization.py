"""
Insecure Deserialization Detector

Detects unsafe deserialization vulnerabilities including:
- Deserialization of untrusted data
- Use of unsafe deserialization functions
- Missing integrity checks (HMAC, signatures)
- Java deserialization gadget chains
- Python pickle vulnerabilities
- PHP unserialize vulnerabilities

CWE-502: Deserialization of Untrusted Data
OWASP Top 10: A08:2021 - Software and Data Integrity Failures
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


class DeserializationDetector(DetectionModule):
    """Detector for insecure deserialization vulnerabilities."""

    # Unsafe deserialization functions by language
    UNSAFE_DESERIALIZE_FUNCTIONS = {
        # Java
        "ObjectInputStream", "readObject", "XMLDecoder.readObject",
        "XStream.fromXML", "Yaml.load", "Kryo.readObject",
        # Python
        "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
        "marshal.loads", "marshal.load", "shelve.open",
        "yaml.load", "PyYAML.load",
        # PHP
        "unserialize", "unserialize_callback_func",
        # .NET
        "BinaryFormatter.Deserialize", "SoapFormatter.Deserialize",
        "NetDataContractSerializer.Deserialize", "JavaScriptSerializer.Deserialize",
        # Ruby
        "Marshal.load", "YAML.load",
        # JavaScript/Node.js
        "node-serialize", "serialize.unserialize"
    }

    # Safe deserialization alternatives
    SAFE_DESERIALIZE_FUNCTIONS = {
        # Java
        "readResolve", "readObjectNoData", "ValidatingObjectInputStream",
        # Python
        "json.loads", "json.load",  # Safe for simple data
        "yaml.safe_load",  # Safe YAML
        # .NET
        "JsonSerializer.Deserialize", "DataContractSerializer.ReadObject"
    }

    # Deserialization protection functions
    PROTECTION_FUNCTIONS = {
        "validateClass", "setAcceptedClasses", "SecureObjectInputStream",
        "registerAllowedClasses", "setWhitelist", "setSerialFilter",
        "ObjectInputFilter", "hmac.verify", "signature.verify"
    }

    # Input sources (for taint tracking)
    INPUT_SOURCES = {
        # HTTP
        "getParameter", "getInputStream", "getReader", "getCookies",
        "request.body", "request.data", "request.POST", "request.GET",
        "$_POST", "$_GET", "$_COOKIE", "$_REQUEST",
        # Network
        "recv", "recvfrom", "read", "readline",
        "socket.recv", "InputStream.read",
        # File
        "readFile", "file.read", "fread"
    }

    # Known dangerous classes (Java gadget chains)
    DANGEROUS_GADGET_CLASSES = [
        "org.apache.commons.collections",
        "org.springframework.beans.factory",
        "com.sun.rowset.JdbcRowSetImpl",
        "javax.management.BadAttributeValueExpException",
        "org.codehaus.groovy.runtime.ConvertedClosure",
        "org.apache.commons.beanutils",
        "org.hibernate.jmx.StatisticsService"
    ]

    # Serialization markers in strings
    SERIALIZATION_MARKERS = [
        r"rO0AB",  # Java serialization base64 (starts with 0xaced)
        r"\xac\xed\x00\x05",  # Java serialization hex
        r"O:\d+:",  # PHP serialization
        r"\x80[\x02-\x04]",  # Python pickle protocol
        r"!!python/object"  # PyYAML object
    ]

    def __init__(self):
        """Initialize deserialization detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=35)
        self.pattern_matcher = PatternMatcher()

        # Add unsafe functions as positive patterns
        for func in self.UNSAFE_DESERIALIZE_FUNCTIONS:
            self.pattern_matcher.add_positive_pattern(
                re.escape(func), f"Unsafe deserialization: {func}")

        # Add safe functions as negative patterns
        for func in self.SAFE_DESERIALIZE_FUNCTIONS:
            self.pattern_matcher.add_negative_pattern(
                re.escape(func), f"Safe deserialization: {func}")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for deserialization vulnerability detection.

        Phase 1: Identify potential insecure deserialization.
        """
        if not disasm or not calls:
            return

        # Check 1: Use of unsafe deserialization functions
        self._detect_unsafe_deserialization(solver, disasm, calls, strings)

        # Check 2: Deserialization of user input without validation
        self._detect_tainted_deserialization(solver, disasm, calls, strings)

        # Check 3: Missing integrity checks (HMAC, signature)
        self._detect_missing_integrity_checks(solver, disasm, calls, strings)

        # Check 4: Dangerous gadget classes (Java)
        self._detect_dangerous_gadget_classes(solver, strings)

        # Check 5: Serialized data patterns in input
        self._detect_serialized_data_patterns(solver, strings)

    def _detect_unsafe_deserialization(self, solver, disasm: List[Dict],
                                      calls: List[Dict], strings: List[str]) -> None:
        """Detect use of unsafe deserialization functions."""
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is an unsafe deserialization function
            is_unsafe = any(unsafe in target
                          for unsafe in self.UNSAFE_DESERIALIZE_FUNCTIONS)

            if not is_unsafe:
                continue

            # Check if there's protection nearby
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            has_protection = False
            lookback = 20
            lookforward = 10

            # Check for protection functions
            call_map = {c["address"]: c for c in calls}

            for j in range(max(0, call_idx - lookback),
                         min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    nearby_call = call_map[instr_addr]
                    nearby_target = nearby_call.get("target", "")

                    if any(prot in nearby_target
                          for prot in self.PROTECTION_FUNCTIONS):
                        has_protection = True
                        break

            if not has_protection:
                vuln_var = Bool(f"deser_unsafe_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Unsafe deserialization at {call_addr:#x}: {target}")

    def _detect_tainted_deserialization(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect deserialization of user-controlled data."""
        call_map = {call["address"]: call for call in calls}
        tainted_vars = set()

        # Step 1: Track user input sources
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_input_source = any(source in target for source in self.INPUT_SOURCES)

            if is_input_source:
                # Mark destination as tainted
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

        # Step 2: Check if tainted data flows to deserialization
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_deserialize = any(deser in target
                               for deser in self.UNSAFE_DESERIALIZE_FUNCTIONS)

            if not is_deserialize:
                continue

            # Check if arguments come from tainted sources
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            lookback = 15
            uses_tainted = False

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "")

                for tainted_var in tainted_vars:
                    if tainted_var in operands:
                        uses_tainted = True
                        break

                if uses_tainted:
                    break

            if uses_tainted:
                vuln_var = Bool(f"deser_tainted_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Tainted deserialization at {call_addr:#x}")

    def _detect_missing_integrity_checks(self, solver, disasm: List[Dict],
                                        calls: List[Dict], strings: List[str]) -> None:
        """Detect deserialization without integrity verification."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_deserialize = any(deser in target
                               for deser in self.UNSAFE_DESERIALIZE_FUNCTIONS)

            if not is_deserialize:
                continue

            # Look for HMAC or signature verification
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            has_integrity_check = False
            lookback = 30

            # Check for integrity verification functions
            integrity_keywords = ["hmac", "signature", "verify", "mac", "sign"]

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "").lower()

                    if any(keyword in prev_target for keyword in integrity_keywords):
                        has_integrity_check = True
                        break

            # Also check strings
            if not has_integrity_check:
                for string in strings:
                    if any(keyword in string.lower() for keyword in integrity_keywords):
                        has_integrity_check = True
                        break

            if not has_integrity_check:
                vuln_var = Bool(f"deser_no_integrity_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Deserialization without integrity check at {call_addr:#x}")

    def _detect_dangerous_gadget_classes(self, solver, strings: List[str]) -> None:
        """Detect presence of dangerous Java gadget chain classes."""
        for string in strings:
            # Check for dangerous classes
            for gadget_class in self.DANGEROUS_GADGET_CLASSES:
                if gadget_class in string:
                    vuln_var = Bool(f"deser_gadget_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Dangerous gadget class found: {gadget_class}")
                    break

    def _detect_serialized_data_patterns(self, solver, strings: List[str]) -> None:
        """Detect serialized data patterns in strings."""
        for string in strings:
            # Check for serialization markers
            for pattern in self.SERIALIZATION_MARKERS:
                if re.search(pattern, string):
                    vuln_var = Bool(f"deser_data_pattern_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Serialized data pattern found: {pattern}")
                    break

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for deserialization vulnerabilities.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "deser_unsafe_" in decl_str:
                findings.extend(self._create_unsafe_deser_finding(
                    decl_str, disasm, calls))

            elif "deser_tainted_" in decl_str:
                findings.extend(self._create_tainted_deser_finding(
                    decl_str, disasm, calls))

            elif "deser_no_integrity_" in decl_str:
                findings.extend(self._create_no_integrity_finding(
                    decl_str, disasm, calls))

            elif "deser_gadget_" in decl_str:
                findings.extend(self._create_gadget_finding(
                    decl_str, strings))

            elif "deser_data_pattern_" in decl_str:
                findings.extend(self._create_data_pattern_finding(
                    decl_str, strings))

        return findings

    def _create_unsafe_deser_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe deserialization function."""
        findings = []

        match = re.search(r"deser_unsafe_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        indicators = [ConfidenceIndicator.TAINT_CONFIRMED]

        # Higher confidence for known-dangerous functions
        critical_funcs = ["readObject", "pickle.loads", "unserialize", "BinaryFormatter"]
        if any(func in target for func in critical_funcs):
            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

        confidence = self.confidence_calc.calculate(indicators)

        findings.append({
            "type": "deserialization",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"Unsafe deserialization function '{target}' used without protection",
            "cwe": "CWE-502",
            "owasp": "A08:2021",
            "details": {
                "vulnerability": "Unsafe deserialization",
                "function": target,
                "issue": "Can lead to remote code execution if attacker controls input"
            },
            "remediation": self._get_remediation("unsafe", target)
        })

        return findings

    def _create_tainted_deser_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict]) -> List[Dict]:
        """Create finding for deserialization of user input."""
        findings = []

        match = re.search(r"deser_tainted_([0-9a-f]+)", decl_str)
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
            "type": "deserialization",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"User-controlled data deserialized in '{target}'",
            "cwe": "CWE-502",
            "owasp": "A08:2021",
            "details": {
                "vulnerability": "Tainted deserialization",
                "function": target,
                "issue": "Attacker can execute arbitrary code via crafted serialized object"
            },
            "remediation": self._get_remediation("tainted")
        })

        return findings

    def _create_no_integrity_finding(self, decl_str: str, disasm: List[Dict],
                                    calls: List[Dict]) -> List[Dict]:
        """Create finding for missing integrity check."""
        findings = []

        match = re.search(r"deser_no_integrity_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT  # Missing protection
        ])

        findings.append({
            "type": "deserialization",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Deserialization without integrity verification in '{target}'",
            "cwe": "CWE-502",
            "owasp": "A08:2021",
            "details": {
                "vulnerability": "Missing integrity check",
                "function": target,
                "issue": "No HMAC or signature verification before deserialization"
            },
            "remediation": self._get_remediation("no_integrity")
        })

        return findings

    def _create_gadget_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for dangerous gadget class."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "deserialization",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "Dangerous deserialization gadget class detected",
                    "cwe": "CWE-502",
                    "owasp": "A08:2021",
                    "details": {
                        "vulnerability": "Gadget chain class",
                        "class": string[:100],
                        "issue": "Class can be exploited in deserialization attacks"
                    },
                    "remediation": self._get_remediation("gadget")
                })
                break

        return findings

    def _create_data_pattern_finding(self, decl_str: str,
                                    strings: List[str]) -> List[Dict]:
        """Create finding for serialized data pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.USER_INPUT_DETECTED
                ])

                findings.append({
                    "type": "deserialization",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "Serialized data pattern detected in input",
                    "cwe": "CWE-502",
                    "owasp": "A08:2021",
                    "details": {
                        "vulnerability": "Serialized data handling",
                        "pattern": string[:100],
                        "issue": "Application accepts serialized data"
                    },
                    "remediation": self._get_remediation("data_pattern")
                })
                break

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "unsafe": {
                "summary": "Avoid deserializing untrusted data or use safe alternatives",
                "steps": [
                    "1. Use safe data formats (JSON, Protocol Buffers) instead of serialization",
                    "2. If deserialization needed, validate with whitelist of allowed classes",
                    "3. Add integrity checks (HMAC, digital signatures)",
                    "4. Use deserialization filters and firewalls"
                ],
                "code_example": f"""
// BAD: Unsafe deserialization
ObjectInputStream ois = new ObjectInputStream(inputStream);
Object obj = ois.readObject();  // Vulnerable!

// GOOD: Use JSON instead
String json = readUserInput();
ObjectMapper mapper = new ObjectMapper();
MyObject obj = mapper.readValue(json, MyObject.class);

// IF SERIALIZATION REQUIRED: Use filters (Java 9+)
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "com.myapp.SafeClass;!*"  // Whitelist only SafeClass
);
ois.setObjectInputFilter(filter);

// BETTER: Custom ValidatingObjectInputStream
class ValidatingObjectInputStream extends ObjectInputStream {{
    private static final Set<String> ALLOWED_CLASSES = Set.of(
        "com.myapp.SafeClass1",
        "com.myapp.SafeClass2"
    );

    @Override
    protected Class<?> resolveClass(ObjectStreamClass desc)
            throws IOException, ClassNotFoundException {{
        if (!ALLOWED_CLASSES.contains(desc.getName())) {{
            throw new InvalidClassException("Unauthorized class: " + desc.getName());
        }}
        return super.resolveClass(desc);
    }}
}}

// Python: Use JSON instead of pickle
// BAD
data = pickle.loads(user_input)

// GOOD
import json
data = json.loads(user_input)

// PHP: Use JSON instead of unserialize
// BAD
$data = unserialize($_POST['data']);

// GOOD
$data = json_decode($_POST['data'], true);
"""
            },
            "tainted": {
                "summary": "Never deserialize user-controlled data",
                "steps": [
                    "1. Use safe data interchange formats (JSON, XML with schema)",
                    "2. If deserialization required, add HMAC verification first",
                    "3. Validate all data against schema before processing",
                    "4. Use deserialization firewalls/filters"
                ],
                "code_example": """
// BAD: User input deserialized directly
byte[] userInput = request.getInputStream().readAllBytes();
ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(userInput));
Object obj = ois.readObject();  // RCE vulnerability!

// GOOD: HMAC verification before deserialization
byte[] userInput = request.getInputStream().readAllBytes();

// 1. Split signature and data
byte[] signature = Arrays.copyOfRange(userInput, 0, 32);
byte[] data = Arrays.copyOfRange(userInput, 32, userInput.length);

// 2. Verify HMAC
Mac mac = Mac.getInstance("HmacSHA256");
SecretKeySpec key = new SecretKeySpec(SECRET_KEY, "HmacSHA256");
mac.init(key);
byte[] expected = mac.doFinal(data);

if (!MessageDigest.isEqual(signature, expected)) {
    throw new SecurityException("Invalid signature");
}

// 3. Only then deserialize
ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
ois.setObjectInputFilter(WHITELIST_FILTER);
Object obj = ois.readObject();

// BETTER: Don't deserialize user input at all
String json = request.getParameter("data");
ObjectMapper mapper = new ObjectMapper();
MyDTO dto = mapper.readValue(json, MyDTO.class);  // Safe, only DTOs
"""
            },
            "no_integrity": {
                "summary": "Add HMAC or digital signature verification",
                "steps": [
                    "1. Sign serialized data with HMAC-SHA256 or better",
                    "2. Verify signature before deserialization",
                    "3. Use constant-time comparison for signatures",
                    "4. Rotate signing keys periodically"
                ],
                "code_example": """
// Serialization with HMAC protection

// 1. Serialize object
ByteArrayOutputStream baos = new ByteArrayOutputStream();
ObjectOutputStream oos = new ObjectOutputStream(baos);
oos.writeObject(myObject);
byte[] serialized = baos.toByteArray();

// 2. Generate HMAC
Mac mac = Mac.getInstance("HmacSHA256");
SecretKeySpec key = new SecretKeySpec(SECRET_KEY, "HmacSHA256");
mac.init(key);
byte[] hmac = mac.doFinal(serialized);

// 3. Combine HMAC + data
byte[] protected = new byte[hmac.length + serialized.length];
System.arraycopy(hmac, 0, protected, 0, hmac.length);
System.arraycopy(serialized, 0, protected, hmac.length, serialized.length);

// 4. Send to user
response.getOutputStream().write(protected);

// Deserialization with verification

// 1. Receive data
byte[] received = request.getInputStream().readAllBytes();

// 2. Split HMAC and data
byte[] receivedHmac = Arrays.copyOfRange(received, 0, 32);
byte[] data = Arrays.copyOfRange(received, 32, received.length);

// 3. Verify HMAC
Mac mac = Mac.getInstance("HmacSHA256");
SecretKeySpec key = new SecretKeySpec(SECRET_KEY, "HmacSHA256");
mac.init(key);
byte[] expectedHmac = mac.doFinal(data);

if (!MessageDigest.isEqual(receivedHmac, expectedHmac)) {
    throw new SecurityException("HMAC verification failed");
}

// 4. Only then deserialize
ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
Object obj = ois.readObject();
"""
            },
            "gadget": {
                "summary": "Remove dangerous classes or use deserialization filters",
                "steps": [
                    "1. Remove vulnerable libraries (commons-collections 3.x)",
                    "2. Update to patched versions",
                    "3. Use deserialization filters to block dangerous classes",
                    "4. Monitor for gadget chain usage"
                ],
                "code_example": """
// Dangerous gadget chains (examples for awareness)

// Apache Commons Collections 3.x (CVE-2015-6420)
// Update to 4.x or use filter

// Prevent with deserialization filter:
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "!org.apache.commons.collections.**;" +
    "!org.springframework.beans.factory.**;" +
    "!com.sun.rowset.**;" +
    "!javax.management.**;" +
    "!org.codehaus.groovy.**;" +
    "com.myapp.**;java.lang.**;java.util.**"
);

ObjectInputStream ois = new ObjectInputStream(input);
ois.setObjectInputFilter(filter);

// Or use SerialKiller (deserialization firewall)
// Add to web.xml or configure globally

// Best: Avoid deserialization entirely
// Use JSON/Protocol Buffers instead
"""
            },
            "data_pattern": {
                "summary": "Validate and sanitize serialized data input",
                "steps": [
                    "1. Detect serialized data patterns in input",
                    "2. Reject if not expected",
                    "3. Use safe formats (JSON) for user input",
                    "4. Apply integrity checks if serialization needed"
                ],
                "code_example": """
// Input validation for serialized data

String input = request.getParameter("data");

// Detect Java serialization
if (input.startsWith("rO0AB") || input.contains("\\xac\\xed")) {
    logger.warn("Java serialization attempt from: " + request.getRemoteAddr());
    throw new SecurityException("Serialized objects not accepted");
}

// Detect PHP serialization
if (input.matches(".*O:\\d+:.*")) {
    logger.warn("PHP serialization attempt");
    throw new SecurityException("Serialized objects not accepted");
}

// Detect Python pickle
if (input.contains("\\x80[\\x02-\\x04]")) {
    logger.warn("Python pickle attempt");
    throw new SecurityException("Serialized objects not accepted");
}

// Only accept JSON
try {
    ObjectMapper mapper = new ObjectMapper();
    MyDTO dto = mapper.readValue(input, MyDTO.class);
} catch (JsonProcessingException e) {
    throw new ValidationException("Invalid JSON");
}
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Use safe data formats instead of serialization",
            "steps": [
                "1. Prefer JSON, XML, or Protocol Buffers",
                "2. If serialization needed, add integrity checks",
                "3. Use class whitelisting",
                "4. Never deserialize untrusted data"
            ]
        })
