"""
Server-Side Template Injection (SSTI) Detector

Detects SSTI vulnerabilities including:
- User input in template rendering
- Unsafe template engines (Jinja2, Twig, Freemarker, etc.)
- Missing template sandboxing
- Expression language injection
- Template code execution

CWE-94: Improper Control of Generation of Code ('Code Injection')
CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine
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


class SSTIDetector(DetectionModule):
    """Detector for Server-Side Template Injection vulnerabilities."""

    # Template rendering functions
    TEMPLATE_RENDER_FUNCTIONS = {
        # Jinja2 (Python)
        "render_template", "render_template_string", "Template.render",
        "jinja2.Template", "Environment.from_string",
        # Twig (PHP)
        "twig.render", "Twig_Template", "createTemplate",
        # Freemarker (Java)
        "Template.process", "Configuration.getTemplate",
        # Velocity (Java)
        "Velocity.evaluate", "VelocityEngine.evaluate",
        # Thymeleaf (Java)
        "TemplateEngine.process", "SpringTemplateEngine.process",
        # Handlebars
        "Handlebars.compile", "template.render",
        # EJS (Node.js)
        "ejs.render", "ejs.compile",
        # Pug/Jade (Node.js)
        "pug.render", "pug.compile",
        # Smarty (PHP)
        "Smarty.fetch", "Smarty.display",
        # ERB (Ruby)
        "ERB.new", "erb.result"
    }

    # Unsafe template engines (allow code execution)
    UNSAFE_TEMPLATE_ENGINES = {
        "render_template_string",  # Jinja2 from string
        "Environment.from_string",  # Jinja2 dynamic
        "eval", "exec",  # Direct code execution
        "Velocity.evaluate",  # Velocity allows arbitrary code
        "ejs.render",  # EJS allows JS execution
        "pug.compile"  # Pug allows code
    }

    # Input sources for taint tracking
    INPUT_SOURCES = {
        # HTTP
        "getParameter", "getInputStream", "getReader",
        "request.body", "request.data", "request.form", "request.query",
        "$_POST", "$_GET", "$_REQUEST", "req.params", "req.query", "req.body",
        # User input
        "input", "readLine", "Scanner.nextLine"
    }

    # SSTI attack patterns
    SSTI_ATTACK_PATTERNS = [
        # Jinja2/Twig
        r"\{\{.*config.*\}\}",
        r"\{\{.*__class__.*\}\}",
        r"\{\{.*__mro__.*\}\}",
        r"\{\{.*__subclasses__.*\}\}",
        r"\{\{.*__globals__.*\}\}",
        r"\{\{.*\[.*\].*\}\}",  # Array access in template
        # Freemarker
        r"<#.*execute.*>",
        r"<#.*api.*>",
        r"\$\{.*\}",  # EL expression
        # Velocity
        r"#set",
        r"#foreach",
        r"\$class",
        # General
        r"\{\{.*7\*7.*\}\}",  # Math eval test
        r"\$\{7\*7\}",  # EL math test
        r"<%.*%>",  # Code execution tags
    ]

    # Safe template functions (sandboxed)
    SAFE_TEMPLATE_FUNCTIONS = {
        "SandboxedEnvironment", "ImmutableSandboxedEnvironment",
        "SafeString", "escape", "mark_safe"
    }

    # Template variable/expression indicators
    TEMPLATE_EXPRESSION_MARKERS = [
        r"\{\{",  # Jinja2, Handlebars
        r"\}\}",
        r"\{%",  # Jinja2 blocks
        r"%\}",
        r"<#",  # Freemarker
        r"#>",
        r"\$\{",  # Velocity, EL
        r"<%",  # ERB, JSP
        r"%>"
    ]

    def __init__(self):
        """Initialize SSTI detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=30)
        self.pattern_matcher = PatternMatcher()

        # Add attack patterns
        for pattern in self.SSTI_ATTACK_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "SSTI attack pattern")

        # Add safe functions as negative patterns
        for func in self.SAFE_TEMPLATE_FUNCTIONS:
            self.pattern_matcher.add_negative_pattern(
                re.escape(func), f"Safe template: {func}")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for SSTI detection.

        Phase 1: Identify potential SSTI vulnerabilities.
        """
        if not disasm or not calls:
            return

        # Check 1: User input in template rendering
        self._detect_tainted_template_rendering(solver, disasm, calls, strings)

        # Check 2: Unsafe template engines
        self._detect_unsafe_template_engines(solver, disasm, calls, strings)

        # Check 3: Template string from user input
        self._detect_dynamic_templates(solver, disasm, calls, strings)

        # Check 4: SSTI attack patterns
        self._detect_ssti_attack_patterns(solver, strings)

        # Check 5: Missing template sandboxing
        self._detect_missing_sandboxing(solver, disasm, calls, strings)

    def _detect_tainted_template_rendering(self, solver, disasm: List[Dict],
                                          calls: List[Dict], strings: List[str]) -> None:
        """Detect user input flowing to template rendering."""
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

        # Step 2: Check if tainted data flows to template rendering
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_template_render = any(func in target
                                    for func in self.TEMPLATE_RENDER_FUNCTIONS)

            if not is_template_render:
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

                # Check for escaping/sanitization
                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(safe in prev_target for safe in ["escape", "sanitize", "safe"]):
                        has_escaping = True

            if uses_tainted and not has_escaping:
                vuln_var = Bool(f"ssti_tainted_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Tainted template rendering at {call_addr:#x}")

    def _detect_unsafe_template_engines(self, solver, disasm: List[Dict],
                                       calls: List[Dict], strings: List[str]) -> None:
        """Detect use of unsafe template engines."""
        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if using unsafe template engine
            is_unsafe = any(unsafe in target for unsafe in self.UNSAFE_TEMPLATE_ENGINES)

            if not is_unsafe:
                continue

            vuln_var = Bool(f"ssti_unsafe_engine_{call_addr:x}")
            solver.add(vuln_var == True)
            logger.debug(f"Unsafe template engine at {call_addr:#x}: {target}")

    def _detect_dynamic_templates(self, solver, disasm: List[Dict],
                                  calls: List[Dict], strings: List[str]) -> None:
        """Detect template strings constructed from user input."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_template_render = any(func in target
                                    for func in self.TEMPLATE_RENDER_FUNCTIONS)

            if not is_template_render:
                continue

            # Check if template string is built dynamically
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            string_building_count = 0
            has_template_markers = False
            lookback = 25

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                mnemonic = instr.get("mnemonic", "")
                operands = instr.get("operands", "")

                # Count string operations
                if mnemonic in ["mov", "movl", "strcat", "strcpy", "sprintf"]:
                    string_building_count += 1

                # Check for template markers
                for marker in self.TEMPLATE_EXPRESSION_MARKERS:
                    if re.search(marker, operands):
                        has_template_markers = True

            # Dynamic template construction is suspicious
            if string_building_count >= 3 or has_template_markers:
                vuln_var = Bool(f"ssti_dynamic_template_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Dynamic template at {call_addr:#x}")

    def _detect_ssti_attack_patterns(self, solver, strings: List[str]) -> None:
        """Detect SSTI attack patterns in strings."""
        for string in strings:
            # Check for attack patterns
            matches = self.pattern_matcher.match(string)

            if matches:
                vuln_var = Bool(f"ssti_attack_pattern_{hash(string)}")
                solver.add(vuln_var == True)
                logger.debug(f"SSTI attack pattern: {string[:50]}")

            # Also check for template expression markers with suspicious content
            for marker_pattern in self.TEMPLATE_EXPRESSION_MARKERS:
                if re.search(marker_pattern, string):
                    # Check if content looks suspicious
                    suspicious_keywords = [
                        "class", "mro", "subclasses", "globals",
                        "import", "exec", "eval", "config",
                        "__", "os.", "sys."
                    ]

                    if any(keyword in string.lower() for keyword in suspicious_keywords):
                        vuln_var = Bool(f"ssti_suspicious_template_{hash(string)}")
                        solver.add(vuln_var == True)
                        logger.debug(f"Suspicious template content: {string[:50]}")
                        break

    def _detect_missing_sandboxing(self, solver, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> None:
        """Detect template rendering without sandboxing."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            is_template_render = any(func in target
                                    for func in self.TEMPLATE_RENDER_FUNCTIONS)

            if not is_template_render:
                continue

            # Check for sandboxing
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            has_sandbox = False
            lookback = 30

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(safe in prev_target for safe in self.SAFE_TEMPLATE_FUNCTIONS):
                        has_sandbox = True
                        break

            # Also check strings for sandbox references
            if not has_sandbox:
                for string in strings:
                    if "sandbox" in string.lower():
                        has_sandbox = True
                        break

            if not has_sandbox:
                vuln_var = Bool(f"ssti_no_sandbox_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Template without sandboxing at {call_addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for SSTI vulnerabilities.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "ssti_tainted_" in decl_str:
                findings.extend(self._create_tainted_finding(
                    decl_str, disasm, calls))

            elif "ssti_unsafe_engine_" in decl_str:
                findings.extend(self._create_unsafe_engine_finding(
                    decl_str, disasm, calls))

            elif "ssti_dynamic_template_" in decl_str:
                findings.extend(self._create_dynamic_template_finding(
                    decl_str, disasm, calls))

            elif "ssti_attack_pattern_" in decl_str or "ssti_suspicious_template_" in decl_str:
                findings.extend(self._create_attack_pattern_finding(
                    decl_str, strings))

            elif "ssti_no_sandbox_" in decl_str:
                findings.extend(self._create_no_sandbox_finding(
                    decl_str, disasm, calls))

        return findings

    def _create_tainted_finding(self, decl_str: str, disasm: List[Dict],
                               calls: List[Dict]) -> List[Dict]:
        """Create finding for tainted template rendering."""
        findings = []

        match = re.search(r"ssti_tainted_([0-9a-f]+)", decl_str)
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
            "type": "ssti",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"User input in template rendering in '{target}'",
            "cwe": "CWE-94",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Server-Side Template Injection",
                "function": target,
                "issue": "User-controlled data rendered in template without escaping"
            },
            "remediation": self._get_remediation("tainted", target)
        })

        return findings

    def _create_unsafe_engine_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe template engine."""
        findings = []

        match = re.search(r"ssti_unsafe_engine_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "ssti",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"Unsafe template engine used: '{target}'",
            "cwe": "CWE-94",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Unsafe template engine",
                "function": target,
                "issue": "Template engine allows arbitrary code execution"
            },
            "remediation": self._get_remediation("unsafe_engine", target)
        })

        return findings

    def _create_dynamic_template_finding(self, decl_str: str, disasm: List[Dict],
                                        calls: List[Dict]) -> List[Dict]:
        """Create finding for dynamic template construction."""
        findings = []

        match = re.search(r"ssti_dynamic_template_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED
        ])

        findings.append({
            "type": "ssti",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Dynamically constructed template in '{target}'",
            "cwe": "CWE-94",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Dynamic template construction",
                "function": target,
                "issue": "Template built at runtime may include user input"
            },
            "remediation": self._get_remediation("dynamic")
        })

        return findings

    def _create_attack_pattern_finding(self, decl_str: str,
                                      strings: List[str]) -> List[Dict]:
        """Create finding for SSTI attack pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "ssti",
                    "severity": "HIGH",
                    "confidence": confidence,
                    "description": "SSTI attack pattern detected",
                    "cwe": "CWE-94",
                    "owasp": "A03:2021",
                    "details": {
                        "vulnerability": "SSTI attack pattern",
                        "pattern": string[:100],
                        "issue": "Template contains code execution patterns"
                    },
                    "remediation": self._get_remediation("attack_pattern")
                })
                break

        return findings

    def _create_no_sandbox_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict]) -> List[Dict]:
        """Create finding for missing sandboxing."""
        findings = []

        match = re.search(r"ssti_no_sandbox_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        target = call.get("target", "unknown") if call else "unknown"

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT  # Missing protection
        ])

        findings.append({
            "type": "ssti",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": f"Template rendering without sandboxing in '{target}'",
            "cwe": "CWE-1336",
            "owasp": "A03:2021",
            "details": {
                "vulnerability": "Missing template sandboxing",
                "function": target,
                "issue": "Template engine not configured with sandbox"
            },
            "remediation": self._get_remediation("no_sandbox")
        })

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "tainted": {
                "summary": "Never render user input directly in templates",
                "steps": [
                    "1. Use static templates with data passed as variables",
                    "2. Enable auto-escaping in template engine",
                    "3. Use sandboxed template environment",
                    "4. Validate and sanitize all template variables"
                ],
                "code_example": f"""
// BAD: User input in template string
const template = req.query.template;  // User controls template!
const html = ejs.render(template, data);  // RCE!

// BAD: render_template_string (Jinja2)
@app.route('/hello')
def hello():
    name = request.args.get('name')
    template = '<h1>Hello {{{{ name }}}}</h1>'
    return render_template_string(template, name=name)  // Vulnerable!

// Attack: ?name={{{{config}}}} exposes Flask config
// Attack: ?name={{{{''.__class__.__mro__[1].__subclasses__()}}}} lists classes

// GOOD: Static template files
@app.route('/hello')
def hello():
    name = request.args.get('name')
    return render_template('hello.html', name=name)  // Safe

// hello.html:
// <h1>Hello {{{{ name | e }}}}</h1>  <!-- Auto-escaped -->

// GOOD: Sandboxed environment (Jinja2)
from jinja2 import Environment, select_autoescape
from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment(
    autoescape=select_autoescape(['html', 'xml'])
)

template = env.from_string(template_string)
output = template.render(name=user_input)  // Sandboxed

// Node.js (EJS) - GOOD
// Use static template files, not strings
const ejs = require('ejs');
const template = fs.readFileSync('template.ejs', 'utf-8');
const html = ejs.render(template, {{ name: userInput }});
"""
            },
            "unsafe_engine": {
                "summary": "Use safe template engines or enable sandboxing",
                "steps": [
                    "1. Prefer template engines with auto-escaping",
                    "2. Enable sandbox mode",
                    "3. Restrict available functions/filters",
                    "4. Never use render_template_string with user input"
                ],
                "code_example": """
// BAD: Unsafe engines
render_template_string(user_input)  // Jinja2
ejs.render(user_input, data)  // EJS
pug.compile(user_input)  // Pug

// GOOD: Safe configuration
// Jinja2 - Use SandboxedEnvironment
from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment()
env.globals.clear()  // Remove all global functions
env.filters = {{'escape': escape}}  // Whitelist safe filters only

template = env.from_string(template_string)
output = template.render(data)

// GOOD: Use Liquid (sandboxed by default)
from liquid import Environment
env = Environment()
template = env.from_string(template_string)
output = template.render(data)  // Safe - limited functionality

// GOOD: Mustache (logic-less template)
import pystache
output = pystache.render(template_string, data)  // No code execution possible
"""
            },
            "dynamic": {
                "summary": "Use static template files instead of dynamic construction",
                "steps": [
                    "1. Load templates from files, not strings",
                    "2. Never concatenate user input into templates",
                    "3. Pass data as template variables",
                    "4. Use template inheritance for customization"
                ],
                "code_example": """
// BAD: Building template dynamically
let template = '<div>';
template += '<h1>' + req.query.title + '</h1>';  // Vulnerable!
template += '<p>{{{{ content }}}}</p>';
template += '</div>';

const html = nunjucks.renderString(template, {{ content: data }});

// GOOD: Static template with variables
// template.html:
// <div>
//   <h1>{{{{ title | safe }}}}</h1>
//   <p>{{{{ content }}}}</p>
// </div>

const html = nunjucks.render('template.html', {{
    title: req.query.title,  // Passed as variable, auto-escaped
    content: data
}});

// GOOD: Template inheritance for customization
// base.html:
// <html>
// {{% block title %}}{{% endblock %}}
// {{% block content %}}{{% endblock %}}
// </html>

// custom.html:
// {{% extends "base.html" %}}
// {{% block title %}}{{{{ page_title }}}}{{% endblock %}}
// {{% block content %}}{{{{ page_content }}}}{{% endblock %}}
"""
            },
            "attack_pattern": {
                "summary": "Validate and sanitize template content",
                "steps": [
                    "1. Reject templates with suspicious patterns",
                    "2. Validate template syntax before rendering",
                    "3. Monitor for exploitation attempts",
                    "4. Use CSP headers to limit damage"
                ],
                "code_example": """
// Input validation
function validateTemplate(template) {
    // Reject dangerous patterns
    const dangerous = [
        /__class__/, /__mro__/, /__subclasses__/, /__globals__/,  // Python
        /config/, /import/, /eval/, /exec/,  // Code execution
        /<#.*execute/, /<#.*api/,  // Freemarker
        /\\$class/, /#set/  // Velocity
    ];

    for (const pattern of dangerous) {
        if (pattern.test(template)) {
            throw new Error('Invalid template: forbidden pattern');
        }
    }

    return template;
}

// Validation before rendering
try {
    const validated = validateTemplate(userTemplate);
    const output = renderTemplate(validated, data);
} catch (err) {
    logger.warn('SSTI attempt blocked:', err);
    return 'Invalid template';
}

// CSP header to limit damage
res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'none'");
"""
            },
            "no_sandbox": {
                "summary": "Enable template sandboxing",
                "steps": [
                    "1. Use SandboxedEnvironment for Jinja2",
                    "2. Restrict available functions and filters",
                    "3. Clear global namespace",
                    "4. Use read-only template context"
                ],
                "code_example": """
// BAD: No sandbox
from jinja2 import Environment
env = Environment()
template = env.from_string(user_template)
output = template.render(data)  // Can access config, __class__, etc.

// GOOD: Sandboxed environment
from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment(
    autoescape=True,
    loader=FileSystemLoader('templates')
)

// Remove dangerous globals
env.globals.clear()

// Whitelist safe filters only
env.filters = {{
    'escape': escape,
    'length': len,
    'upper': str.upper
}}

template = env.from_string(user_template)
output = template.render(data)  // Limited functionality

// GOOD: Restrict template environment
// Create custom sandbox that intercepts attribute access
from jinja2.sandbox import SandboxedEnvironment

class RestrictedEnvironment(SandboxedEnvironment):
    def is_safe_attribute(self, obj, attr, value):
        # Block access to private attributes
        if attr.startswith('_'):
            return False
        # Block access to config, app, request
        if attr in ['config', 'app', 'request']:
            return False
        return True

env = RestrictedEnvironment()
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Use static templates with sandboxing",
            "steps": [
                "1. Load templates from files, not user input",
                "2. Enable template sandboxing",
                "3. Use auto-escaping",
                "4. Validate template variables"
            ]
        })
