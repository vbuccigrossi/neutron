# detection_modules/sql_injection.py
from .base_module import DetectionModule
from z3 import Solver, String, Bool, sat
import re
import logging
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from neutron.detection.helpers import (
    ConfidenceCalculator,
    ConfidenceIndicator,
    ContextAnalyzer,
    PatternMatcher
)

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class SQLInjectionDetector(DetectionModule):
    """
    Detects SQL injection vulnerabilities by tracking tainted input flow
    into SQL query construction and execution.

    Covers:
    - String concatenation in SQL queries
    - Missing parameterized queries
    - Dynamic SQL construction with user input
    - Unsafe escaping functions
    - Second-order SQL injection
    """

    # SQL execution functions (sinks)
    SQL_EXEC_FUNCTIONS = {
        # MySQL/MariaDB
        "mysql_query", "mysql_real_query", "mysql_stmt_execute",
        # PostgreSQL
        "PQexec", "PQexecParams", "PQprepare",
        # SQLite
        "sqlite3_exec", "sqlite3_prepare", "sqlite3_prepare_v2",
        # ODBC
        "SQLExecDirect", "SQLExecute", "SQLPrepare",
        # Oracle
        "OCIStmtExecute", "OCIStmtPrepare",
        # SQL Server
        "SQLExecDirectW", "SQLExecuteW",
        # JDBC (Java)
        "executeQuery", "executeUpdate", "execute",
        # PDO (PHP)
        "exec", "query",
        # Python DB-API
        "execute", "executemany",
        # Node.js
        "query", "run", "all", "get"
    }

    # Safe parameterized query functions (safe sinks)
    SAFE_SQL_FUNCTIONS = {
        "mysql_stmt_prepare", "mysql_stmt_bind_param",
        "PQexecParams", "PQprepare",
        "sqlite3_prepare_v2", "sqlite3_bind_text",
        "executeQuery",  # When using PreparedStatement
        "prepare", "bind_param"
    }

    # Input sources
    INPUT_SOURCES = {
        "argv", "argc", "getenv", "getopt", "getopt_long",
        "read", "fread", "recv", "recvfrom", "recvmsg",
        "scanf", "fscanf", "sscanf", "gets", "fgets", "getline",
        "SSL_read", "BIO_read",
        "$_GET", "$_POST", "$_REQUEST", "$_COOKIE",  # PHP
        "request.args", "request.form", "request.json",  # Python Flask
        "req.query", "req.body", "req.params"  # Node.js Express
    }

    # String building/concatenation functions
    STRING_BUILDERS = {
        "sprintf", "snprintf", "strcat", "strncat", "strcpy", "strncpy",
        "strdup", "strndup",
        "concat", "append",  # C++ string
        "StringBuffer", "StringBuilder",  # Java
        "str_replace", "str_concat"  # Various
    }

    # Unsafe escaping functions (provide false sense of security)
    UNSAFE_ESCAPE = {
        "mysql_escape_string",  # Deprecated, use mysql_real_escape_string
        "addslashes",  # PHP - insufficient
        "stripslashes"
    }

    # SQL keywords for query detection
    SQL_KEYWORDS = {
        "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE",
        "ALTER", "EXEC", "EXECUTE", "UNION", "WHERE", "FROM", "JOIN"
    }

    def __init__(self):
        """Initialize SQL injection detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.85)
        self.context_analyzer = ContextAnalyzer(window_size=20)
        self.pattern_matcher = PatternMatcher()

        # Add safe query patterns
        safe_patterns = [
            r'^\s*SELECT\s+\*\s+FROM\s+\w+\s+WHERE\s+id\s*=\s*\?',  # Parameterized
            r'^\s*"SELECT.*"\s*$',  # Static string literal only
        ]
        for pattern in safe_patterns:
            self.pattern_matcher.add_negative_pattern(pattern, "Safe parameterized query")

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        strings = func.get("strings", [])
        mem_accesses = func.get("memory_accesses", [])
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))
        variables = func.get("variables", {})

        # Step 1: Identify input sources (taint sources)
        taint_sources = {}
        for call in calls:
            target = call.get("target", "")
            if target in self.INPUT_SOURCES:
                call_addr = call.get("address", "")
                dest = self._get_assigned_var(disasm, call_addr)
                if dest:
                    taint_sources[dest] = (call_addr, target)

        # Also track tainted parameters
        for param in tainted_params:
            taint_sources[param] = ("param", param)

        # Step 2: Track taint propagation through string operations
        tainted_vars = set(taint_sources.keys())

        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.STRING_BUILDERS:
                args = self._get_call_args(disasm, call_addr)
                if len(args) < 2:
                    continue

                dest = args[0]
                sources = args[1:]

                # If any source is tainted, destination becomes tainted
                if any(src in tainted_vars or any(t in src for t in tainted_vars) for src in sources):
                    tainted_vars.add(dest)

        # Also propagate through assignments
        for access in mem_accesses:
            operand = access.get("operand", "")
            if "=" in operand:
                parts = operand.split("=", 1)
                if len(parts) == 2:
                    dest = parts[0].strip()
                    src = parts[1].strip()
                    if any(t in src for t in tainted_vars):
                        tainted_vars.add(dest)

        # Step 3: Detect SQL queries in strings
        sql_queries = {}
        for s in strings:
            string_val = s.get("string", "")
            addr = s.get("address", "")

            # Check if string contains SQL keywords
            if self._contains_sql_keywords(string_val):
                sql_queries[addr] = string_val

        # Step 4: Check SQL execution functions for tainted input
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.SQL_EXEC_FUNCTIONS:
                # Skip if using safe parameterized version
                if target in self.SAFE_SQL_FUNCTIONS:
                    # Check if actually using parameters correctly
                    if not self._has_dynamic_construction(disasm, call_addr, tainted_vars):
                        continue

                args = self._get_call_args(disasm, call_addr)
                if not args:
                    continue

                query_arg = args[0]  # First arg is usually the query

                # Check if query argument is tainted
                is_tainted = (query_arg in tainted_vars or
                             any(t in query_arg for t in tainted_vars))

                # Check if query is dynamically constructed
                is_dynamic = self._has_dynamic_construction(disasm, call_addr, tainted_vars)

                # Check for unsafe escaping
                has_unsafe_escape = self._has_unsafe_escape(disasm, calls, call_addr)

                if is_tainted or is_dynamic:
                    # Model in Z3
                    query_str = String(f"{func_name}_{call_addr}_query")
                    solver.add(query_str != "")

                    is_vulnerable = Bool(f"{func_name}_{call_addr}_sqli")
                    solver.add(is_vulnerable == True)

                    # Find the source of taint
                    source_info = self._find_taint_source(query_arg, taint_sources, tainted_vars)

                    self._add_potential_finding(
                        func_name, call_addr, target, query_arg,
                        source_info[0], source_info[1],
                        is_dynamic, has_unsafe_escape
                    )

        # Step 5: Check for string concatenation forming SQL queries
        for i, instr in enumerate(disasm):
            instr_text = instr.get("instruction", "")
            addr = instr.get("address", "")

            # Look for string concatenation operations
            if any(op in instr_text.upper() for op in ["STRCAT", "CONCAT", "APPEND", "+"]):
                # Check if involves tainted data and SQL keywords
                involves_tainted = any(t in instr_text for t in tainted_vars)
                involves_sql = any(kw in instr_text.upper() for kw in self.SQL_KEYWORDS)

                if involves_tainted and involves_sql:
                    # Look ahead for SQL execution
                    for j in range(i, min(i + 20, len(disasm))):
                        future_instr = disasm[j].get("instruction", "")
                        if any(sql_func in future_instr for sql_func in self.SQL_EXEC_FUNCTIONS):
                            sql_exec_addr = disasm[j].get("address", "")

                            concat_var = String(f"{func_name}_{addr}_concat")
                            solver.add(concat_var != "")

                            self._add_potential_finding(
                                func_name, sql_exec_addr, "dynamic_sql", instr_text,
                                "string_concatenation", addr,
                                True, False
                            )
                            break

    def _contains_sql_keywords(self, string_val: str) -> bool:
        """Check if string contains SQL keywords."""
        upper_str = string_val.upper()
        return any(kw in upper_str for kw in self.SQL_KEYWORDS)

    def _has_dynamic_construction(self, disasm: list, call_addr: str, tainted_vars: set) -> bool:
        """Check if query is dynamically constructed before execution."""
        call_idx = self._find_addr_index(disasm, call_addr)
        if call_idx == -1:
            return False

        # Look backwards for string operations
        for i in range(max(0, call_idx - 15), call_idx):
            instr = disasm[i].get("instruction", "")
            # Check for concatenation/formatting operations
            if any(op in instr.upper() for op in ["STRCAT", "SPRINTF", "CONCAT", "+"]):
                if any(t in instr for t in tainted_vars):
                    return True

        return False

    def _has_unsafe_escape(self, disasm: list, calls: list, call_addr: str) -> bool:
        """Check if using unsafe escaping functions."""
        call_idx = self._find_addr_index(disasm, call_addr)
        if call_idx == -1:
            return False

        # Look for escape function calls before SQL execution
        for call in calls:
            target = call.get("target", "")
            if target in self.UNSAFE_ESCAPE:
                escape_addr = call.get("address", "")
                escape_idx = self._find_addr_index(disasm, escape_addr)
                if escape_idx != -1 and escape_idx < call_idx and (call_idx - escape_idx) < 20:
                    return True

        return False

    def _find_taint_source(self, query_arg: str, taint_sources: dict, tainted_vars: set) -> tuple:
        """Find the original source of taint."""
        # Direct match
        if query_arg in taint_sources:
            return taint_sources[query_arg]

        # Check if contains tainted variable
        for tainted_var in tainted_vars:
            if tainted_var in query_arg:
                if tainted_var in taint_sources:
                    return taint_sources[tainted_var]

        return ("unknown", "user_input")

    def _find_addr_index(self, disasm: list, addr: str) -> int:
        """Find index of address in disassembly."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == addr:
                return i
        return -1

    def _get_assigned_var(self, disasm: list, call_addr: str) -> str:
        """Get variable assigned from function call."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(i, min(i + 5, len(disasm))):
                    next_instr = disasm[j].get("instruction", "").upper()
                    if "MOV" in next_instr and ("=" in next_instr or "," in next_instr):
                        return next_instr.split("=")[0].strip() if "=" in next_instr else next_instr.split(",")[0].strip()
        return None

    def _get_call_args(self, disasm: list, call_addr: str) -> list:
        """Extract function call arguments."""
        args = []
        for i, instr in enumerate(disasm):
            if instr.get("address") == call_addr:
                for j in range(max(0, i - 10), i):
                    prev = disasm[j].get("instruction", "").upper()
                    if any(op in prev for op in ["MOV", "PUSH", "LEA"]):
                        parts = prev.split(", ")
                        if len(parts) > 1:
                            args.append(parts[1].strip())
                    elif "CALL" in prev:
                        break
        return args[::-1] if args else []

    def _add_potential_finding(self, func_name, addr, sink, query_arg,
                               source_func, source_addr, is_dynamic, has_unsafe_escape):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((
            func_name, addr, sink, query_arg, source_func,
            source_addr, is_dynamic, has_unsafe_escape
        ))

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, sink, query_arg, source_func, source_addr, is_dynamic, unsafe_escape in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Analyze context for dynamic confidence
                    addr_idx = next((i for i, instr in enumerate(disasm)
                                   if instr.get("address") == addr), -1)

                    indicators = []
                    if addr_idx != -1:
                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                        indicators = ctx.get("indicators", [])

                        # SQL injection specific indicators
                        if not ctx.get("has_sanitization"):
                            indicators.append(ConfidenceIndicator.USER_INPUT_DETECTED)
                        if source_func in self.INPUT_SOURCES:
                            indicators.append(ConfidenceIndicator.TAINT_CONFIRMED)
                        if is_dynamic:
                            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

                    confidence = self.confidence_calc.calculate(indicators)

                    message = f"SQL injection in {sink}: query constructed from {source_func}"
                    if is_dynamic:
                        message += " via dynamic string concatenation"
                    if unsafe_escape:
                        message += " (using unsafe escape function)"

                    message += f" (confidence: {confidence:.2f})"

                    severity = "CRITICAL"
                    if not is_dynamic and not unsafe_escape:
                        severity = "HIGH"

                    finding_key = (func_name, addr, query_arg)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "SQL Injection",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": "CWE-89",
                            "remediation": self._get_remediation(sink, source_func)
                        })
                        reported.add(finding_key)

                del self._potential_findings

        return findings

    def _get_remediation(self, sink: str, source: str) -> str:
        """Generate remediation guidance."""
        return f"""SQL Injection remediation for {sink} with input from {source}:

1. **Use Parameterized Queries (REQUIRED):**
   ```sql
   -- BAD (vulnerable):
   query = "SELECT * FROM users WHERE id = " + user_input

   -- GOOD (safe):
   query = "SELECT * FROM users WHERE id = ?"
   stmt.bind(1, user_input)
   ```

2. **Language-Specific Examples:**

   **C (MySQL):**
   ```c
   MYSQL_STMT *stmt = mysql_stmt_init(conn);
   mysql_stmt_prepare(stmt, "SELECT * FROM users WHERE id = ?", -1);
   mysql_stmt_bind_param(stmt, bind);
   ```

   **Python:**
   ```python
   cursor.execute("SELECT * FROM users WHERE id = %s", (user_input,))
   ```

   **Java:**
   ```java
   PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
   stmt.setString(1, userInput);
   ```

   **PHP:**
   ```php
   $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
   $stmt->execute([$userInput]);
   ```

3. **Additional Protections:**
   - Use ORM frameworks when possible
   - Implement least-privilege database accounts
   - Validate and sanitize all input (defense in depth)
   - Use WAF (Web Application Firewall) for additional protection

4. **What NOT to do:**
   - ❌ String concatenation/interpolation
   - ❌ mysql_escape_string (deprecated)
   - ❌ addslashes (insufficient)
   - ❌ Blacklist-based filtering

**Remember:** Parameterized queries are the ONLY reliable defense against SQL injection."""
