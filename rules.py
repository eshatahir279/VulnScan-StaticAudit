"""Security rule definitions, CWE mappings, and severity scoring weights."""

from dataclasses import dataclass, asdict
from typing import Dict, List


SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 3,
}


@dataclass(frozen=True)
class SecurityRule:
    """Immutable definition for a static security or secret detection rule."""

    rule_id: str
    title: str
    severity: str
    cwe_id: str
    category: str
    description: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        """Serialize the rule metadata into a plain dictionary."""
        return asdict(self)


RULES: Dict[str, SecurityRule] = {
    "VULN-001": SecurityRule(
        rule_id="VULN-001",
        title="Arbitrary Code Execution via eval() or exec()",
        severity="CRITICAL",
        cwe_id="CWE-95",
        category="Code Injection",
        description=(
            "Calling eval() or exec() compiles and executes arbitrary Python "
            "expressions or statements at runtime. If any part of the input is "
            "user-controlled, an attacker can execute system commands or read "
            "sensitive process memory."
        ),
        remediation=(
            "Replace eval() with ast.literal_eval() for parsing Python literals, "
            "or use json.loads() for structured data. Remove exec() and dispatch "
            "via explicit function mappings instead."
        ),
    ),
    "VULN-002": SecurityRule(
        rule_id="VULN-002",
        title="OS Command Injection via Shell Execution",
        severity="CRITICAL",
        cwe_id="CWE-78",
        category="Command Injection",
        description=(
            "Using os.system(), os.popen(), or subprocess functions with "
            "shell=True invokes a system shell to interpret the command string, "
            "allowing shell metacharacters to inject unintended commands."
        ),
        remediation=(
            "Use subprocess.run() with an explicit argument list and shell=False "
            "(the default), e.g., subprocess.run(['ls', '-la'], check=True, shell=False). "
            "Validate and allowlist any dynamic arguments before passing them."
        ),
    ),
    "VULN-003": SecurityRule(
        rule_id="VULN-003",
        title="Insecure Deserialization of Untrusted Data",
        severity="CRITICAL",
        cwe_id="CWE-502",
        category="Deserialization",
        description=(
            "Deserializing untrusted payloads with pickle, cPickle, marshal, or "
            "yaml.load() without SafeLoader allows attackers to instantiate arbitrary "
            "classes and execute code during object reconstruction."
        ),
        remediation=(
            "Use JSON (json.loads) for data interchange. When YAML is required, "
            "always use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly."
        ),
    ),
    "VULN-004": SecurityRule(
        rule_id="VULN-004",
        title="SQL Injection via Dynamic String Formatting",
        severity="CRITICAL",
        cwe_id="CWE-89",
        category="SQL Injection",
        description=(
            "Constructing SQL queries with f-strings, % formatting, .format(), or "
            "string concatenation mixes SQL syntax with untrusted data, enabling "
            "attackers to alter query logic or extract database tables."
        ),
        remediation=(
            "Use parameterized queries supported by your database driver, e.g., "
            "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,)) or "
            "named placeholders (:user_id) with bound parameters."
        ),
    ),
    "VULN-005": SecurityRule(
        rule_id="VULN-005",
        title="Exposed API Key, Cloud Token, or Connection Secret",
        severity="CRITICAL",
        cwe_id="CWE-798",
        category="Secret Exposure",
        description=(
            "A recognizable service token, cloud access key, JWT, or credentialed "
            "connection URI is hardcoded directly in source code or configuration."
        ),
        remediation=(
            "Revoke and rotate the exposed token immediately. Load credentials "
            "from environment variables (os.environ.get) or a dedicated secrets "
            "manager, and add secret files to .gitignore."
        ),
    ),
    "VULN-006": SecurityRule(
        rule_id="VULN-006",
        title="Embedded Private Key Material",
        severity="CRITICAL",
        cwe_id="CWE-321",
        category="Secret Exposure",
        description=(
            "A PEM-encoded private key header was found inside source or config "
            "text. Storing asymmetric private keys in repositories exposes signing "
            "and decryption identities."
        ),
        remediation=(
            "Remove the private key from version control, rotate the certificate "
            "or SSH key pair, and mount key files at runtime via secure secret "
            "volumes or KMS."
        ),
    ),
    "VULN-007": SecurityRule(
        rule_id="VULN-007",
        title="Hardcoded Password or Sensitive Credential",
        severity="HIGH",
        cwe_id="CWE-798",
        category="Credential Management",
        description=(
            "A password, secret key, or token identifier is assigned a static "
            "string literal. Hardcoded credentials cannot be rotated independently "
            "and leak whenever source files are shared."
        ),
        remediation=(
            "Read secrets from environment variables (os.environ['SECRET_KEY']) "
            "or inject them via deployment configuration rather than literal values."
        ),
    ),
    "VULN-008": SecurityRule(
        rule_id="VULN-008",
        title="High-Entropy Secret String Detected",
        severity="HIGH",
        cwe_id="CWE-798",
        category="Entropy Analysis",
        description=(
            "A string literal exhibits high Shannon entropy characteristic of "
            "cryptographic keys, signing secrets, or bearer tokens."
        ),
        remediation=(
            "Verify whether this value is a live credential. If so, move it out "
            "of source code into an environment variable or vault and rotate the key."
        ),
    ),
    "VULN-009": SecurityRule(
        rule_id="VULN-009",
        title="Weak Cryptographic Hash Algorithm (MD5 / SHA-1)",
        severity="MEDIUM",
        cwe_id="CWE-327",
        category="Cryptography",
        description=(
            "MD5 and SHA-1 are vulnerable to practical collision attacks and are "
            "unsuitable for integrity verification, digital signatures, or password "
            "hashing."
        ),
        remediation=(
            "Use hashlib.sha256() or hashlib.blake2b() for data integrity checks, "
            "and use Argon2, bcrypt, or hashlib.scrypt() / PBKDF2 for passwords."
        ),
    ),
    "VULN-010": SecurityRule(
        rule_id="VULN-010",
        title="TLS Certificate Verification Disabled",
        severity="HIGH",
        cwe_id="CWE-295",
        category="Transport Security",
        description=(
            "Setting verify=False disables TLS certificate chain and hostname "
            "validation, exposing outbound HTTPS requests to man-in-the-middle "
            "interception."
        ),
        remediation=(
            "Remove verify=False so certificate verification remains enabled, or "
            "pass verify='/path/to/ca-bundle.crt' for private certificate authorities."
        ),
    ),
    "VULN-011": SecurityRule(
        rule_id="VULN-011",
        title="Framework Debug Mode Enabled",
        severity="MEDIUM",
        cwe_id="CWE-489",
        category="Security Misconfiguration",
        description=(
            "Running a web application with debug=True can expose interactive "
            "stack traces, environment variables, and arbitrary code execution "
            "consoles in production."
        ),
        remediation=(
            "Disable debug mode in production or drive it safely via an explicit "
            "development-only environment variable defaulting to False."
        ),
    ),
    "VULN-012": SecurityRule(
        rule_id="VULN-012",
        title="Insecure Temporary File Creation (tempfile.mktemp)",
        severity="LOW",
        cwe_id="CWE-377",
        category="Race Condition",
        description=(
            "tempfile.mktemp() returns a filename without creating the file "
            "atomically, creating a time-of-check to time-of-use (TOCTOU) symlink "
            "race condition."
        ),
        remediation=(
            "Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or "
            "tempfile.mkstemp(), which create the file securely with 0600 permissions."
        ),
    ),
}


def get_rule(rule_id: str) -> SecurityRule:
    """Return a registered SecurityRule by ID."""
    if rule_id not in RULES:
        raise KeyError(f"Unknown security rule ID: {rule_id}")
    return RULES[rule_id]


def list_rules() -> List[Dict[str, str]]:
    """Return all rule definitions ordered by rule ID."""
    return [RULES[key].to_dict() for key in sorted(RULES.keys())]
