# detection_modules/weak_cryptography.py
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
    ContextAnalyzer
)

# Set up logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class WeakCryptographyDetector(DetectionModule):
    """
    Detects usage of weak or broken cryptographic algorithms and configurations.

    Covers:
    - Weak hash algorithms (MD5, SHA1)
    - Weak encryption (DES, RC4, 3DES)
    - Insecure modes (ECB)
    - Hardcoded cryptographic material (IVs, keys)
    - Insecure random number generation
    - Disabled certificate validation
    """

    # Weak hash algorithms
    WEAK_HASHES = {
        "MD5", "md5", "MD4", "md4", "SHA1", "sha1", "SHA-1",
        "MD5_Init", "MD5_Update", "MD5_Final",
        "SHA1_Init", "SHA1_Update", "SHA1_Final",
        "EVP_md5", "EVP_sha1", "EVP_md4"
    }

    # Weak encryption algorithms
    WEAK_CIPHERS = {
        "DES", "des", "3DES", "RC4", "rc4", "RC2", "Blowfish",
        "DES_ecb_encrypt", "DES_cbc_encrypt",
        "EVP_des_ecb", "EVP_des_cbc", "EVP_rc4",
        "AES_ecb", "EVP_aes_128_ecb", "EVP_aes_256_ecb"  # ECB mode is weak
    }

    # Insecure random functions
    WEAK_RANDOM = {
        "rand", "srand", "random", "srandom",
        "Math.random",  # JavaScript
        "Random",  # Python old Random class (not secrets)
        "mt_rand"  # PHP
    }

    # Secure alternatives (for remediation)
    SECURE_RANDOM = {
        "RAND_bytes", "getrandom", "getentropy",
        "secrets.token_bytes", "os.urandom",
        "SecureRandom", "crypto.randomBytes"
    }

    # Certificate validation bypass patterns
    CERT_BYPASS_PATTERNS = [
        r"SSL_VERIFY_NONE",
        r"CERT_NONE",
        r"verify\s*=\s*False",
        r"setHostnameVerifier.*ALLOW_ALL",
        r"checkServerTrusted.*\{\s*\}",  # Empty implementation
        r"TrustManager.*\{\s*\}"
    ]

    # Hardcoded crypto material patterns
    HARDCODED_CRYPTO_PATTERNS = [
        r"(key|Key|KEY)\s*=\s*['\"][\w+/=]{16,}['\"]",  # Base64 keys
        r"(iv|IV|Iv)\s*=\s*['\"][\w+/=]{16,}['\"]",     # Base64 IVs
        r"(salt|SALT|Salt)\s*=\s*['\"][\w+/=]{8,}['\"]"  # Base64 salts
    ]

    def __init__(self):
        """Initialize weak cryptography detector with helper utilities."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.80)
        self.context_analyzer = ContextAnalyzer(window_size=15)

    def gather_constraints(self, solver: Solver, func: dict, options: dict):
        func_name = func.get("name", "unknown")
        calls = func.get("calls", [])
        disasm = func.get("disassembly", [])
        strings = func.get("strings", [])
        variables = func.get("variables", {})
        taint_info = func.get("taintInfo", {})
        tainted_params = set(taint_info.get("taintedParams", []))

        # Step 1: Detect weak hash algorithm usage
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.WEAK_HASHES:
                weak_algo = self._identify_algorithm(target)
                algo_var = String(f"{func_name}_{call_addr}_algo")
                solver.add(algo_var == weak_algo)

                is_weak = Bool(f"{func_name}_{call_addr}_weak_hash")
                solver.add(is_weak == True)

                # Check context - password hashing is worse than checksums
                is_password_context = self._is_password_context(disasm, calls, call_addr)

                self._add_potential_finding(
                    func_name, call_addr, "weak_hash", weak_algo,
                    is_password_context, target
                )

        # Step 2: Detect weak encryption algorithms
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.WEAK_CIPHERS:
                weak_cipher = self._identify_algorithm(target)
                cipher_var = String(f"{func_name}_{call_addr}_cipher")
                solver.add(cipher_var == weak_cipher)

                is_weak = Bool(f"{func_name}_{call_addr}_weak_cipher")
                solver.add(is_weak == True)

                # Check if ECB mode (especially bad)
                is_ecb = "ecb" in target.lower() or "ECB" in target

                self._add_potential_finding(
                    func_name, call_addr, "weak_cipher", weak_cipher,
                    is_ecb, target
                )

        # Step 3: Detect insecure random number generation
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address", "")

            if target in self.WEAK_RANDOM:
                rand_func = String(f"{func_name}_{call_addr}_random")
                solver.add(rand_func == target)

                is_weak_random = Bool(f"{func_name}_{call_addr}_weak_random")
                solver.add(is_weak_random == True)

                # Check if used for security purposes (keys, tokens, etc.)
                is_security_context = self._is_security_context(disasm, call_addr, variables)

                self._add_potential_finding(
                    func_name, call_addr, "weak_random", target,
                    is_security_context, target
                )

        # Step 4: Detect certificate validation bypass
        for i, instr in enumerate(disasm):
            instr_text = instr.get("instruction", "")
            addr = instr.get("address", "")

            for pattern in self.CERT_BYPASS_PATTERNS:
                if re.search(pattern, instr_text, re.IGNORECASE):
                    bypass_var = Bool(f"{func_name}_{addr}_cert_bypass")
                    solver.add(bypass_var == True)

                    self._add_potential_finding(
                        func_name, addr, "cert_bypass", pattern,
                        True, "SSL/TLS configuration"
                    )

        # Step 5: Detect hardcoded cryptographic material
        for s in strings:
            string_val = s.get("string", "")
            addr = s.get("address", "")

            for pattern in self.HARDCODED_CRYPTO_PATTERNS:
                if re.search(pattern, string_val):
                    crypto_material = String(f"{func_name}_{addr}_hardcoded_crypto")
                    solver.add(crypto_material == string_val[:50])  # First 50 chars

                    is_hardcoded = Bool(f"{func_name}_{addr}_hardcoded")
                    solver.add(is_hardcoded == True)

                    self._add_potential_finding(
                        func_name, addr, "hardcoded_crypto", string_val[:50],
                        True, "string constant"
                    )

        # Step 6: Check for hardcoded IVs/keys in code
        for instr in disasm:
            instr_text = instr.get("instruction", "")
            addr = instr.get("address", "")

            # Look for MOV instructions with hex patterns that might be crypto material
            if "MOV" in instr_text.upper():
                # Match long hex constants (potential keys/IVs)
                hex_match = re.search(r"0x[0-9a-fA-F]{16,}", instr_text)
                if hex_match:
                    hex_val = hex_match.group(0)

                    # Check if near crypto function calls
                    if self._near_crypto_call(disasm, calls, addr):
                        hardcoded_var = String(f"{func_name}_{addr}_hardcoded_hex")
                        solver.add(hardcoded_var == hex_val)

                        self._add_potential_finding(
                            func_name, addr, "hardcoded_crypto", hex_val,
                            True, "hex constant"
                        )

    def _identify_algorithm(self, func_name: str) -> str:
        """Identify the specific algorithm from function name."""
        func_lower = func_name.lower()
        if "md5" in func_lower:
            return "MD5"
        elif "sha1" in func_lower or "sha-1" in func_lower:
            return "SHA1"
        elif "md4" in func_lower:
            return "MD4"
        elif "des" in func_lower and "3des" not in func_lower:
            return "DES"
        elif "3des" in func_lower:
            return "3DES"
        elif "rc4" in func_lower:
            return "RC4"
        elif "rc2" in func_lower:
            return "RC2"
        elif "ecb" in func_lower:
            return "ECB mode"
        else:
            return func_name

    def _is_password_context(self, disasm: list, calls: list, addr: str) -> bool:
        """Check if hash is used in password context (worse than checksums)."""
        # Look for password-related strings or function names nearby
        password_keywords = ["password", "passwd", "pwd", "auth", "credential", "login"]

        for call in calls:
            target = call.get("target", "")
            if any(kw in target.lower() for kw in password_keywords):
                # Check if close to our hash call
                if abs(int(call.get("address", "0"), 16) - int(addr, 16)) < 100:
                    return True

        return False

    def _is_security_context(self, disasm: list, addr: str, variables: dict) -> bool:
        """Check if random number is used for security (keys, tokens, session IDs)."""
        security_keywords = ["key", "token", "session", "nonce", "salt", "secret"]

        # Check variable names
        for var_name in variables.keys():
            if any(kw in var_name.lower() for kw in security_keywords):
                return True

        # Check nearby instructions for security-related operations
        addr_idx = self._find_addr_index(disasm, addr)
        if addr_idx != -1:
            for i in range(addr_idx, min(addr_idx + 10, len(disasm))):
                instr_text = disasm[i].get("instruction", "")
                if any(kw in instr_text.lower() for kw in security_keywords):
                    return True

        return False

    def _near_crypto_call(self, disasm: list, calls: list, addr: str) -> bool:
        """Check if address is near a cryptographic function call."""
        crypto_keywords = ["encrypt", "decrypt", "cipher", "aes", "des", "rsa", "hash"]

        addr_val = int(addr, 16) if isinstance(addr, str) else addr

        for call in calls:
            target = call.get("target", "").lower()
            call_addr = call.get("address", "")

            if any(kw in target for kw in crypto_keywords):
                call_addr_val = int(call_addr, 16) if isinstance(call_addr, str) else call_addr
                if abs(call_addr_val - addr_val) < 50:  # Within 50 bytes
                    return True

        return False

    def _find_addr_index(self, disasm: list, addr: str) -> int:
        """Find index of address in disassembly."""
        for i, instr in enumerate(disasm):
            if instr.get("address") == addr:
                return i
        return -1

    def _add_potential_finding(self, func_name, addr, vuln_type, algo_or_pattern,
                               is_critical_context, target):
        if not hasattr(self, "_potential_findings"):
            self._potential_findings = []
        self._potential_findings.append((
            func_name, addr, vuln_type, algo_or_pattern, is_critical_context, target
        ))

    def check_feasibility(self, solver: Solver, func: dict, options: dict) -> list:
        findings = []
        func_name = func.get("name", "unknown")
        reported = set()
        disasm = func.get("disassembly", [])

        if solver.check() == sat:
            model = solver.model()
            if hasattr(self, "_potential_findings"):
                for f_name, addr, vuln_type, algo_or_pattern, is_critical, target in self._potential_findings:
                    if f_name != func_name:
                        continue

                    # Analyze context for dynamic confidence
                    addr_idx = next((i for i, instr in enumerate(disasm)
                                   if instr.get("address") == addr), -1)

                    indicators = []
                    if addr_idx != -1:
                        ctx = self.context_analyzer.analyze_context(disasm, addr_idx)
                        indicators = ctx.get("indicators", [])

                    # Add specific indicators based on vulnerability type
                    if is_critical:
                        indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)
                    if vuln_type in ["weak_hash", "weak_cipher"]:
                        indicators.append(ConfidenceIndicator.USED_IN_CRYPTO)

                    confidence = self.confidence_calc.calculate(indicators)

                    # Build message based on vulnerability type
                    if vuln_type == "weak_hash":
                        message = f"Weak hash algorithm detected: {algo_or_pattern}"
                        severity = "CRITICAL" if is_critical else "HIGH"
                        cwe = "CWE-327"
                        if is_critical:
                            message += " (used in password/authentication context)"
                        else:
                            message += " (use SHA-256 or SHA-3 instead)"

                    elif vuln_type == "weak_cipher":
                        message = f"Weak encryption algorithm detected: {algo_or_pattern}"
                        severity = "CRITICAL" if is_critical else "HIGH"
                        cwe = "CWE-327"
                        if is_critical:
                            message += " (ECB mode is especially insecure)"
                        message += f" in {target}"

                    elif vuln_type == "weak_random":
                        message = f"Insecure random number generation: {algo_or_pattern}"
                        severity = "CRITICAL" if is_critical else "MEDIUM"
                        cwe = "CWE-338"
                        if is_critical:
                            message += " (used in security context - use cryptographically secure PRNG)"

                    elif vuln_type == "cert_bypass":
                        message = f"Certificate validation disabled: {algo_or_pattern}"
                        severity = "CRITICAL"
                        cwe = "CWE-295"
                        message += " (enables man-in-the-middle attacks)"

                    elif vuln_type == "hardcoded_crypto":
                        message = f"Hardcoded cryptographic material: {algo_or_pattern[:30]}..."
                        severity = "CRITICAL"
                        cwe = "CWE-321"
                        message += " (keys/IVs should be generated or loaded securely)"

                    else:
                        message = f"Cryptographic issue: {algo_or_pattern}"
                        severity = "HIGH"
                        cwe = "CWE-327"

                    message += f" (confidence: {confidence:.2f})"

                    finding_key = (func_name, addr, vuln_type)
                    if finding_key not in reported:
                        context = self._get_context(func, addr, options.get("binary_path", "N/A"))
                        findings.append({
                            "function": func_name,
                            "vulnerability": "Weak Cryptography",
                            "message": message,
                            "severity": severity,
                            "confidence": confidence,
                            "address": addr,
                            "file": options.get("binary_path", "N/A"),
                            "context": context,
                            "cwe": cwe,
                            "remediation": self._get_remediation(vuln_type, algo_or_pattern)
                        })
                        reported.add(finding_key)

                del self._potential_findings

        return findings

    def _get_remediation(self, vuln_type: str, algo_or_pattern: str) -> str:
        """Generate specific remediation guidance."""
        if vuln_type == "weak_hash":
            return f"""Replace {algo_or_pattern} with secure alternatives:

1. For password hashing:
   - Use bcrypt, scrypt, or Argon2
   - Never use MD5/SHA1 for passwords
   - Example: bcrypt.hashpw(password, bcrypt.gensalt())

2. For data integrity:
   - Use SHA-256, SHA-384, or SHA-512
   - For HMAC: Use HMAC-SHA256 or better
   - Example: hashlib.sha256(data).hexdigest()

3. For digital signatures:
   - Use SHA-256 or SHA-3 with RSA/ECDSA
   - Avoid SHA1 (deprecated by most CAs)"""

        elif vuln_type == "weak_cipher":
            return f"""Replace {algo_or_pattern} with secure alternatives:

1. Use AES in secure modes:
   - AES-GCM (authenticated encryption)
   - AES-CBC with HMAC
   - Never use ECB mode

2. For asymmetric encryption:
   - RSA-OAEP (minimum 2048-bit keys)
   - ECDH with P-256 or better

3. Implementation:
   - Use well-tested libraries (OpenSSL, libsodium)
   - Generate unique IVs for each encryption
   - Use authenticated encryption when possible"""

        elif vuln_type == "weak_random":
            return f"""Replace {algo_or_pattern} with cryptographically secure PRNG:

1. For C/C++:
   - Use RAND_bytes() from OpenSSL
   - Use getrandom() or getentropy() on Linux
   - Windows: CryptGenRandom()

2. For Python:
   - Use secrets module: secrets.token_bytes()
   - Or os.urandom()
   - Never use random module for security

3. For JavaScript:
   - Use crypto.getRandomValues()
   - Node.js: crypto.randomBytes()"""

        elif vuln_type == "cert_bypass":
            return """Enable proper certificate validation:

1. Remove SSL_VERIFY_NONE or verify=False
2. Enable certificate chain validation
3. Check hostname matches certificate
4. Pin certificates for high-security applications

Example (Python):
  response = requests.get(url, verify=True)  # Enable validation

Example (OpenSSL):
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);"""

        elif vuln_type == "hardcoded_crypto":
            return """Remove hardcoded cryptographic material:

1. Generate keys/IVs dynamically:
   - Generate unique IV per encryption
   - Derive keys from user passwords (PBKDF2, scrypt)

2. Store keys securely:
   - Use key management systems (AWS KMS, Azure Key Vault)
   - Use hardware security modules (HSM) for production
   - Store in secure key files with restricted permissions

3. Never commit keys to source code:
   - Use environment variables
   - Use secure configuration management
   - Rotate keys regularly"""

        else:
            return "Review cryptographic implementation and use current best practices (NIST, OWASP)"
