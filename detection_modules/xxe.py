"""
XML External Entity (XXE) Injection Detector

Detects XXE vulnerabilities including:
- Insecure XML parser configuration (DTD processing enabled)
- External entity expansion enabled
- Missing input validation on XML
- Billion Laughs attack vectors (XML bombs)
- SSRF via XXE
- File disclosure via XXE

CWE-611: Improper Restriction of XML External Entity Reference
OWASP Top 10: A05:2021 - Security Misconfiguration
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


class XXEDetector(DetectionModule):
    """Detector for XML External Entity (XXE) vulnerabilities."""

    # XML parsing libraries and functions
    XML_PARSERS = {
        # Java
        "DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory",
        "SAXReader", "DocumentBuilder", "XMLReader",
        # Python
        "xml.etree.ElementTree", "xml.dom.minidom", "lxml.etree",
        "xml.sax", "defusedxml", "xmltodict",
        # PHP
        "simplexml_load_string", "simplexml_load_file", "DOMDocument",
        "XMLReader", "xml_parser_create",
        # C/C++
        "libxml2", "xmlParseFile", "xmlReadFile", "xmlParseDoc",
        # .NET
        "XmlDocument", "XmlTextReader", "XPathDocument"
    }

    # XML parsing functions
    XML_PARSE_FUNCTIONS = {
        # Java
        "parse", "parseXML", "parseDocument", "newDocumentBuilder",
        "newSAXParser", "newXMLInputFactory",
        # Python
        "parse", "fromstring", "XML", "parseString",
        "iterparse", "XMLParser",
        # PHP
        "simplexml_load_string", "simplexml_load_file",
        "loadXML", "load",
        # C/C++
        "xmlParseFile", "xmlReadFile", "xmlParseMemory",
        "xmlParseDoc", "xmlCtxtReadFile"
    }

    # Secure parser configuration patterns
    SECURE_CONFIG_PATTERNS = [
        # Java - Disable DTDs
        r"setFeature.*DISALLOW_DOCTYPE_DECL.*true",
        r"setFeature.*http://apache\.org/xml/features/disallow-doctype-decl.*true",
        # Java - Disable external entities
        r"setFeature.*FEATURE_SECURE_PROCESSING.*true",
        r"setFeature.*http://xml\.org/sax/features/external-general-entities.*false",
        r"setFeature.*http://xml\.org/sax/features/external-parameter-entities.*false",
        # Python - defusedxml
        r"defusedxml",
        r"forbid_dtd\s*=\s*True",
        r"forbid_entities\s*=\s*True",
        # PHP
        r"libxml_disable_entity_loader\s*\(\s*true\s*\)",
        r"LIBXML_NOENT.*false",
        # C/C++
        r"XML_PARSE_NOENT.*0",
        r"xmlSetFeature.*XML_FEATURE_PROCESS_XINCLUDES.*0"
    ]

    # Insecure parser configuration patterns
    INSECURE_CONFIG_PATTERNS = [
        # External entity expansion enabled
        r"setFeature.*external.*entities.*true",
        r"LIBXML_NOENT",
        r"XML_PARSE_NOENT",
        r"ProcessInlineSchema.*true",
        r"ProhibitDtd.*false",
        # Entity expansion enabled
        r"setExpandEntityReferences\s*\(\s*true\s*\)",
        r"entity.*expansion.*true",
        # DTD processing enabled
        r"ProcessDtd.*true",
        r"DtdProcessing\.Parse"
    ]

    # User input sources (for taint tracking)
    INPUT_SOURCES = {
        # HTTP parameters
        "getParameter", "getInputStream", "getReader",
        "request.body", "request.data", "request.form",
        "$_POST", "$_GET", "$_REQUEST",
        # File uploads
        "getFile", "uploaded_file", "file.read",
        # Network
        "recv", "recvfrom", "read", "readline"
    }

    # XXE attack patterns in strings
    XXE_ATTACK_PATTERNS = [
        r"<!DOCTYPE.*\[.*<!ENTITY",  # DOCTYPE with ENTITY
        r"<!ENTITY.*SYSTEM",  # External entity
        r"<!ENTITY.*PUBLIC",  # Public entity
        r"&xxe;",  # Entity reference
        r"file:///",  # File protocol (common in XXE)
        r"<!ENTITY.*%.*SYSTEM"  # Parameter entity
    ]

    # Billion Laughs patterns
    BILLION_LAUGHS_PATTERNS = [
        r"<!ENTITY\s+\w+\s+\"(&\w+;)+\"",  # Nested entity expansion
        r"lol\d+",  # Common billion laughs naming
    ]

    def __init__(self):
        """Initialize XXE detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.70)
        self.context_analyzer = ContextAnalyzer(window_size=40)
        self.pattern_matcher = PatternMatcher()

        # Add secure config as negative patterns
        for pattern in self.SECURE_CONFIG_PATTERNS:
            self.pattern_matcher.add_negative_pattern(pattern, "Secure XML configuration")

        # Add insecure config as positive patterns
        for pattern in self.INSECURE_CONFIG_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Insecure XML configuration")

        # Add attack patterns
        for pattern in self.XXE_ATTACK_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "XXE attack pattern")

        for pattern in self.BILLION_LAUGHS_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Billion Laughs attack")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for XXE detection.

        Phase 1: Identify potential XXE vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: Insecure XML parser configuration
        self._detect_insecure_parser_config(solver, disasm, calls, strings)

        # Check 2: XML parsing without security configuration
        self._detect_unconfigured_parsers(solver, disasm, calls, strings)

        # Check 3: User input directly parsed as XML
        self._detect_tainted_xml_parsing(solver, disasm, calls, strings)

        # Check 4: XXE attack patterns in XML content
        self._detect_xxe_attack_patterns(solver, strings)

        # Check 5: Billion Laughs / XML bomb patterns
        self._detect_xml_bomb_patterns(solver, strings)

    def _detect_insecure_parser_config(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect explicitly insecure XML parser configurations."""
        # Check strings for insecure configuration patterns
        for string in strings:
            # Skip if secure configuration is present
            secure_matches = [pattern for pattern in self.SECURE_CONFIG_PATTERNS
                            if re.search(pattern, string, re.IGNORECASE)]
            if secure_matches:
                continue

            # Check for insecure patterns
            insecure_matches = [pattern for pattern in self.INSECURE_CONFIG_PATTERNS
                              if re.search(pattern, string, re.IGNORECASE)]

            if insecure_matches:
                vuln_var = Bool(f"xxe_insecure_config_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"Insecure XML config: {string[:50]}")

    def _detect_unconfigured_parsers(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect XML parsers without explicit security configuration."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is XML parser creation/usage
            is_xml_parser = any(parser in target for parser in self.XML_PARSERS)
            is_xml_parse = any(func in target for func in self.XML_PARSE_FUNCTIONS)

            if not (is_xml_parser or is_xml_parse):
                continue

            # Look for security configuration after parser creation
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            has_security_config = False
            lookforward = 30

            # Check subsequent calls for security configuration
            for j in range(call_idx + 1, min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    next_call = call_map[instr_addr]
                    next_target = next_call.get("target", "")

                    # Check for setFeature or security-related calls
                    if any(keyword in next_target.lower()
                          for keyword in ["setfeature", "disallow", "disable",
                                        "secure", "forbid", "noent"]):
                        has_security_config = True
                        break

            # Also check strings for security configuration
            if not has_security_config:
                for string in strings:
                    if any(re.search(pattern, string, re.IGNORECASE)
                          for pattern in self.SECURE_CONFIG_PATTERNS):
                        has_security_config = True
                        break

            if not has_security_config:
                vuln_var = Bool(f"xxe_no_security_config_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"XML parser without security config at {call_addr:#x}")

    def _detect_tainted_xml_parsing(self, solver, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> None:
        """Detect user input being parsed as XML without validation."""
        call_map = {call["address"]: call for call in calls}

        # Track tainted variables (user input)
        tainted_vars = set()

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Step 1: Identify user input sources
            is_input_source = any(source in target for source in self.INPUT_SOURCES)

            if is_input_source:
                # Mark destination as tainted
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call_addr), -1)

                if call_idx != -1 and call_idx + 1 < len(disasm):
                    # Look for variable assignment after input
                    next_instr = disasm[call_idx + 1]
                    if next_instr.get("mnemonic") in ["mov", "movl", "movq", "str"]:
                        operands = next_instr.get("operands", "")
                        if operands:
                            dest_var = operands.split(",")[0].strip()
                            tainted_vars.add(dest_var)
                            logger.debug(f"Tainted var: {dest_var} from {target}")

            # Step 2: Check if tainted data flows to XML parser
            is_xml_parse = any(func in target for func in self.XML_PARSE_FUNCTIONS)

            if is_xml_parse:
                # Check if arguments come from tainted sources
                call_idx = next((idx for idx, instr in enumerate(disasm)
                               if instr.get("address") == call_addr), -1)

                if call_idx == -1:
                    continue

                # Look back for parameter loading
                lookback = 10
                uses_tainted = False

                for j in range(max(0, call_idx - lookback), call_idx):
                    instr = disasm[j]
                    operands = instr.get("operands", "")

                    # Check if tainted variable is used
                    for tainted_var in tainted_vars:
                        if tainted_var in operands:
                            uses_tainted = True
                            break

                    if uses_tainted:
                        break

                if uses_tainted:
                    vuln_var = Bool(f"xxe_tainted_parse_{call_addr:x}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Tainted XML parsing at {call_addr:#x}")

    def _detect_xxe_attack_patterns(self, solver, strings: List[str]) -> None:
        """Detect XXE attack patterns in XML strings."""
        for string in strings:
            # Check for XXE attack indicators
            for pattern in self.XXE_ATTACK_PATTERNS:
                if re.search(pattern, string, re.IGNORECASE):
                    vuln_var = Bool(f"xxe_attack_pattern_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"XXE attack pattern found: {string[:50]}")
                    break

    def _detect_xml_bomb_patterns(self, solver, strings: List[str]) -> None:
        """Detect Billion Laughs (XML bomb) patterns."""
        for string in strings:
            # Check for nested entity expansion patterns
            entity_count = len(re.findall(r"<!ENTITY", string))

            # Billion Laughs typically has 10+ nested entities
            if entity_count >= 10:
                vuln_var = Bool(f"xxe_xml_bomb_count_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"Potential XML bomb: {entity_count} entities")

            # Check for explicit billion laughs patterns
            for pattern in self.BILLION_LAUGHS_PATTERNS:
                if re.search(pattern, string, re.IGNORECASE):
                    vuln_var = Bool(f"xxe_xml_bomb_pattern_{hash(string)}")
                    solver.add(vuln_var == True)
                    logger.debug(f"Billion Laughs pattern found: {string[:50]}")
                    break

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for XXE vulnerabilities.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "xxe_insecure_config_" in decl_str:
                findings.extend(self._create_insecure_config_finding(
                    decl_str, strings))

            elif "xxe_no_security_config_" in decl_str:
                findings.extend(self._create_no_config_finding(
                    decl_str, disasm, calls))

            elif "xxe_tainted_parse_" in decl_str:
                findings.extend(self._create_tainted_parse_finding(
                    decl_str, disasm, calls))

            elif "xxe_attack_pattern_" in decl_str:
                findings.extend(self._create_attack_pattern_finding(
                    decl_str, strings))

            elif "xxe_xml_bomb" in decl_str:
                findings.extend(self._create_xml_bomb_finding(
                    decl_str, strings))

        return findings

    def _create_insecure_config_finding(self, decl_str: str,
                                       strings: List[str]) -> List[Dict]:
        """Create finding for explicitly insecure XML parser configuration."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED,
                    ConfidenceIndicator.MULTIPLE_INDICATORS
                ])

                findings.append({
                    "type": "xxe",
                    "severity": "CRITICAL",
                    "confidence": confidence,
                    "description": "XML parser configured to allow external entities",
                    "cwe": "CWE-611",
                    "owasp": "A05:2021",
                    "details": {
                        "vulnerability": "Insecure XML parser configuration",
                        "config": string[:150],
                        "issue": "External entity processing explicitly enabled"
                    },
                    "remediation": self._get_remediation("insecure_config")
                })
                break

        return findings

    def _create_no_config_finding(self, decl_str: str, disasm: List[Dict],
                                  calls: List[Dict]) -> List[Dict]:
        """Create finding for XML parser without security configuration."""
        findings = []

        match = re.search(r"xxe_no_security_config_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        indicators = [ConfidenceIndicator.SANITIZATION_PRESENT]  # Missing protection

        # Higher confidence for known-vulnerable parsers
        vulnerable_parsers = ["DocumentBuilderFactory", "SAXParserFactory",
                            "simplexml", "lxml.etree"]
        if any(parser in target for parser in vulnerable_parsers):
            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

        confidence = self.confidence_calc.calculate(indicators)

        findings.append({
            "type": "xxe",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"XML parser '{target}' created without XXE protection",
            "cwe": "CWE-611",
            "owasp": "A05:2021",
            "details": {
                "vulnerability": "Missing XXE protection",
                "parser": target,
                "issue": "No security features configured to prevent XXE"
            },
            "remediation": self._get_remediation("no_config", target)
        })

        return findings

    def _create_tainted_parse_finding(self, decl_str: str, disasm: List[Dict],
                                     calls: List[Dict]) -> List[Dict]:
        """Create finding for user input parsed as XML."""
        findings = []

        match = re.search(r"xxe_tainted_parse_([0-9a-f]+)", decl_str)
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
            "type": "xxe",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"User input parsed as XML without validation in '{target}'",
            "cwe": "CWE-611",
            "owasp": "A05:2021",
            "details": {
                "vulnerability": "Tainted XML parsing",
                "parser": target,
                "issue": "User-controlled data parsed as XML without sanitization"
            },
            "remediation": self._get_remediation("tainted_parse")
        })

        return findings

    def _create_attack_pattern_finding(self, decl_str: str,
                                      strings: List[str]) -> List[Dict]:
        """Create finding for XXE attack pattern detected."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "xxe",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "XXE attack pattern detected in XML content",
                    "cwe": "CWE-611",
                    "owasp": "A05:2021",
                    "details": {
                        "vulnerability": "XXE attack pattern",
                        "pattern": string[:150],
                        "issue": "XML contains external entity references"
                    },
                    "remediation": self._get_remediation("attack_pattern")
                })
                break

        return findings

    def _create_xml_bomb_finding(self, decl_str: str,
                                strings: List[str]) -> List[Dict]:
        """Create finding for XML bomb (Billion Laughs) pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED,
                    ConfidenceIndicator.MULTIPLE_INDICATORS
                ])

                findings.append({
                    "type": "xxe",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "XML bomb (Billion Laughs) attack pattern detected",
                    "cwe": "CWE-611",
                    "owasp": "A05:2021",
                    "details": {
                        "vulnerability": "XML bomb / Billion Laughs",
                        "pattern": string[:150],
                        "issue": "Nested entity expansion can cause DoS"
                    },
                    "remediation": self._get_remediation("xml_bomb")
                })
                break

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "insecure_config": {
                "summary": "Disable external entity processing in XML parser",
                "steps": [
                    "1. Disable DTD processing completely",
                    "2. Disable external entity expansion",
                    "3. Disable external parameter entities",
                    "4. Enable secure processing features"
                ],
                "code_example": """
// BAD: External entities enabled
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setExpandEntityReferences(true);  // Vulnerable!

// GOOD: Java - Secure configuration
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);

// GOOD: Python - Use defusedxml
from defusedxml.ElementTree import parse
tree = parse('data.xml')

// GOOD: PHP
libxml_disable_entity_loader(true);
$dom = new DOMDocument();
$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_DTDATTR);
"""
            },
            "no_config": {
                "summary": f"Configure {context} with XXE protection",
                "steps": [
                    "1. Add security features immediately after parser creation",
                    "2. Use secure-by-default libraries when possible",
                    "3. Disable all external entity processing",
                    "4. Validate XML schema if needed"
                ],
                "code_example": f"""
// BAD: No security configuration
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(xmlFile);

// GOOD: Comprehensive security configuration
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();

// Disable DTDs completely
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);

// If DTDs needed, disable external entities
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

// Disable entity expansion
factory.setExpandEntityReferences(false);
factory.setXIncludeAware(false);

DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(xmlFile);

// BETTER: Use secure library
// Python
from defusedxml.ElementTree import parse
tree = parse('data.xml')

// Java
// Use SAX with secure defaults or JAXB with validation
"""
            },
            "tainted_parse": {
                "summary": "Validate and sanitize user input before XML parsing",
                "steps": [
                    "1. Never parse untrusted XML without validation",
                    "2. Use XML schema validation (XSD)",
                    "3. Configure parser securely (disable external entities)",
                    "4. Sanitize input to remove DOCTYPE and ENTITY declarations"
                ],
                "code_example": """
// BAD: User input parsed directly
String userXml = request.getParameter("xml");
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(new InputSource(new StringReader(userXml)));

// GOOD: Secure parser + validation
// 1. Configure parser securely
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setExpandEntityReferences(false);

// 2. Validate against schema
SchemaFactory schemaFactory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
Schema schema = schemaFactory.newSchema(new File("schema.xsd"));
factory.setSchema(schema);

// 3. Parse with error handling
try {
    DocumentBuilder builder = factory.newDocumentBuilder();
    builder.setErrorHandler(new StrictErrorHandler());

    String userXml = request.getParameter("xml");

    // 4. Optional: Strip DOCTYPE declarations
    userXml = userXml.replaceAll("<!DOCTYPE[^>]*>", "");

    Document doc = builder.parse(new InputSource(new StringReader(userXml)));
} catch (SAXException e) {
    throw new ValidationException("Invalid XML", e);
}

// BETTER: Use defusedxml (Python)
from defusedxml.ElementTree import fromstring
try:
    user_xml = request.form['xml']
    tree = fromstring(user_xml, forbid_dtd=True, forbid_entities=True)
except Exception as e:
    return "Invalid XML", 400
"""
            },
            "attack_pattern": {
                "summary": "Reject XML with external entity references",
                "steps": [
                    "1. Inspect XML for DOCTYPE and ENTITY declarations",
                    "2. Reject XML containing external entities",
                    "3. Use secure parser configuration",
                    "4. Log and alert on XXE attempts"
                ],
                "code_example": """
// Input validation before parsing
String xml = getUserInput();

// Check for dangerous patterns
if (xml.contains("<!DOCTYPE") ||
    xml.contains("<!ENTITY") ||
    xml.contains("SYSTEM") ||
    xml.contains("PUBLIC")) {

    logger.warn("XXE attack attempt detected from: " + request.getRemoteAddr());
    throw new SecurityException("Malicious XML detected");
}

// Still use secure parser
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
// ... other security features

// XXE Attack Example (for reference):
/*
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<data>&xxe;</data>
*/
// This would read /etc/passwd if parser is vulnerable!
"""
            },
            "xml_bomb": {
                "summary": "Limit entity expansion to prevent DoS",
                "steps": [
                    "1. Disable entity expansion completely",
                    "2. Set limits on entity expansion depth/count",
                    "3. Use timeout for XML parsing",
                    "4. Monitor resource usage during parsing"
                ],
                "code_example": """
// Billion Laughs Attack Example:
/*
<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
  <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
  <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
  <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
  <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<lolz>&lol9;</lolz>
*/
// Expands to 10^9 "lol" strings = 3GB memory!

// GOOD: Protection against XML bombs
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();

// 1. Disable entity expansion
factory.setExpandEntityReferences(false);

// 2. Disable DTDs completely (best protection)
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);

// 3. Set limits (if DTDs needed)
factory.setFeature("http://javax.xml.XMLConstants/feature/secure-processing", true);

// 4. Use timeout
ExecutorService executor = Executors.newSingleThreadExecutor();
Future<Document> future = executor.submit(() -> {
    DocumentBuilder builder = factory.newDocumentBuilder();
    return builder.parse(xmlFile);
});

try {
    Document doc = future.get(5, TimeUnit.SECONDS);  // 5 second timeout
} catch (TimeoutException e) {
    future.cancel(true);
    throw new SecurityException("XML parsing timeout - possible DoS attack");
}

// Python - defusedxml handles this automatically
from defusedxml.ElementTree import parse
tree = parse('data.xml')  # Protected against billion laughs
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Configure XML parser securely to prevent XXE",
            "steps": [
                "1. Disable DTD processing",
                "2. Disable external entity expansion",
                "3. Use secure libraries (defusedxml, etc.)",
                "4. Validate XML against schema"
            ]
        })
