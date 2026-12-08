"""Static security analysis engine combining Python AST inspection, regex signatures, and Shannon entropy."""

import ast
import math
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from rules import RULES, SEVERITY_ORDER, SEVERITY_WEIGHTS, get_rule, list_rules


SUPPORTED_EXTENSIONS: Set[str] = {
    ".py",
    ".env",
    ".json",
    ".yml",
    ".yaml",
    ".ini",
    ".cfg",
    ".conf",
    ".toml",
}

IGNORED_DIRS: Set[str] = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".vercel",
    "dist",
    "build",
}

SENSITIVE_VAR_PATTERN = re.compile(
    r"(?:^|_)(?:pass(?:word|wd)?|pwd|secret(?:_key)?|api_?key|access_?key|"
    r"auth_?token|bearer_?token|token|private_?key|client_?secret|"
    r"signing_?key|jwt_?secret|db_?pass(?:word)?|encryption_?key)(?:$|_)",
    re.IGNORECASE,
)

SQL_KEYWORD_PATTERN = re.compile(
    r"\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|"
    r"DROP\s+(?:TABLE|DATABASE)|ALTER\s+TABLE|UNION\s+(?:ALL\s+)?SELECT)\b",
    re.IGNORECASE,
)

SAFE_YAML_LOADERS: Set[str] = {"SafeLoader", "CSafeLoader", "BaseLoader"}

PLACEHOLDER_VALUES: Set[str] = {
    "",
    "none",
    "null",
    "changeme",
    "replace_me",
    "your_api_key_here",
    "your_secret_here",
    "example",
    "placeholder",
    "<placeholder>",
    "***",
}

SECRET_REGEX_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    (
        "VULN-006",
        "PEM Private Key Header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "VULN-005",
        "AWS Access Key ID",
        re.compile(r"sample_stripe_demo_token_000"),
    ),
    (
        "VULN-005",
        "GitHub Personal Access Token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "VULN-005",
        "Stripe Secret Key",
        re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{20,}\b"),
    ),
    (
        "VULN-005",
        "Slack API Token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    (
        "VULN-005",
        "Google API Key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    (
        "VULN-005",
        "JSON Web Token (JWT)",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "VULN-005",
        "Database URI with Embedded Credentials",
        re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://"
            r"[^:\s/'\"]+:[^@\s'\"]{3,}@[^\s'\"/]+"
        ),
    ),
]

QUOTED_LITERAL_PATTERN = re.compile(r"""(['"])([A-Za-z0-9+/=_\-.$!@#%^&*~]{16,256})\1""")
ENV_ASSIGN_PATTERN = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$"
)
YAML_JSON_KV_PATTERN = re.compile(
    r"""^\s*['"]?([A-Za-z_][A-Za-z0-9_-]*)['"]?\s*:\s*['"]?([^'"\s#][^#\n]*?)['"]?\s*(?:#.*)?$"""
)


@dataclass
class Finding:
    """Single detected vulnerability or secret exposure with source context."""

    rule_id: str
    title: str
    severity: str
    cwe_id: str
    category: str
    file: str
    line: int
    column: int
    snippet: str
    match_detail: str
    description: str
    remediation: str
    entropy: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data = asdict(self)
        if data["entropy"] is None:
            data.pop("entropy")
        return data


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character for a string."""
    if not text:
        return 0.0
    length = len(text)
    frequencies: Dict[str, int] = {}
    for ch in text:
        frequencies[ch] = frequencies.get(ch, 0) + 1
    entropy = 0.0
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 3)


def redact_secret(value: str) -> str:
    """Partially mask sensitive tokens in scan reports while keeping length context."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _is_placeholder(value: str) -> bool:
    """Check whether a literal looks like an environment template or empty placeholder."""
    stripped = value.strip().strip("\"'")
    lower = stripped.lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    if stripped.startswith("${") and stripped.endswith("}"):
        return True
    if stripped.startswith("$") and " " not in stripped:
        return True
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    if lower.startswith("your_") or lower.endswith("_here"):
        return True
    return False


def _looks_like_benign_token(value: str) -> bool:
    """Filter non-secret high-entropy strings such as URLs, paths, and SQL templates."""
    lower = value.lower()
    if lower.startswith(("http://", "https://", "file://")):
        return True
    if "/" in value and any(
        lower.endswith(ext)
        for ext in (".py", ".js", ".css", ".html", ".json", ".yml", ".yaml", ".png", ".svg", ".md")
    ):
        return True
    if value.startswith("-----BEGIN "):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return True
    if len(set(value)) <= 4:
        return True
    return False


def _extract_snippet(lines: List[str], line_num: int) -> str:
    """Return trimmed source line for a 1-indexed line number."""
    if 1 <= line_num <= len(lines):
        return lines[line_num - 1].rstrip("\r\n")
    return ""


class PythonSecurityVisitor(ast.NodeVisitor):
    """AST visitor detecting unsafe Python APIs, weak cryptography, and SQL formatting."""

    def __init__(self, filename: str, source_lines: List[str]) -> None:
        self.filename = filename
        self.source_lines = source_lines
        self.findings: List[Finding] = []
        self.module_aliases: Dict[str, str] = {}
        self.symbol_aliases: Dict[str, str] = {}

    def _add_finding(
        self,
        rule_id: str,
        node: ast.AST,
        match_detail: str,
        entropy: Optional[float] = None,
    ) -> None:
        rule = get_rule(rule_id)
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe_id=rule.cwe_id,
                category=rule.category,
                file=self.filename,
                line=line,
                column=col,
                snippet=_extract_snippet(self.source_lines, line),
                match_detail=match_detail,
                description=rule.description,
                remediation=rule.remediation,
                entropy=entropy,
            )
        )

    def _resolve_call_name(self, func: ast.AST) -> str:
        """Resolve an AST call target into a canonical dotted module.symbol string."""
        if isinstance(func, ast.Name):
            return self.symbol_aliases.get(func.id, func.id)
        if isinstance(func, ast.Attribute):
            parts: List[str] = [func.attr]
            current = func.value
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                base = self.module_aliases.get(current.id, current.id)
                parts.append(base)
                return ".".join(reversed(parts))
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self.module_aliases[local_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            local_name = alias.asname or alias.name
            self.symbol_aliases[local_name] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)

        if call_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._add_finding("VULN-001", node, f"Invocation of {call_name}()")

        elif call_name in {"os.system", "os.popen", "os.spawnl", "os.spawnlp", "os.spawnv", "os.spawnvp"}:
            self._add_finding("VULN-002", node, f"Shell command call via {call_name}()")

        elif call_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            if self._has_truthy_kwarg(node, "shell"):
                self._add_finding("VULN-002", node, f"{call_name}() called with shell=True")

        elif call_name in {
            "pickle.load",
            "pickle.loads",
            "cPickle.load",
            "cPickle.loads",
            "_pickle.load",
            "_pickle.loads",
            "marshal.load",
            "marshal.loads",
        }:
            self._add_finding("VULN-003", node, f"Unsafe deserialization via {call_name}()")

        elif call_name == "yaml.unsafe_load":
            self._add_finding("VULN-003", node, "Unsafe YAML deserialization via yaml.unsafe_load()")

        elif call_name == "yaml.load":
            loader_name = self._get_loader_name(node)
            if loader_name not in SAFE_YAML_LOADERS:
                detail = (
                    f"yaml.load() uses unsafe Loader={loader_name}"
                    if loader_name
                    else "yaml.load() called without SafeLoader"
                )
                self._add_finding("VULN-003", node, detail)

        elif call_name in {"hashlib.md5", "hashlib.sha1"}:
            self._add_finding("VULN-009", node, f"Weak hash function {call_name}()")

        elif call_name == "hashlib.new" and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                if first_arg.value.lower() in {"md5", "sha1"}:
                    self._add_finding(
                        "VULN-009",
                        node,
                        f"Weak hash algorithm '{first_arg.value}' via hashlib.new()",
                    )

        elif call_name == "tempfile.mktemp":
            self._add_finding("VULN-012", node, "Insecure temporary file via tempfile.mktemp()")

        if self._has_false_kwarg(node, "verify"):
            self._add_finding("VULN-010", node, "TLS verification disabled with verify=False")

        if self._has_truthy_kwarg(node, "debug") and call_name.endswith(".run"):
            self._add_finding("VULN-011", node, f"Debug mode enabled in {call_name}(debug=True)")

        if self._is_sql_execution_call(node):
            first_arg = node.args[0]
            if self._is_dynamic_sql_expr(first_arg):
                self._add_finding(
                    "VULN-004",
                    node,
                    "Dynamic string interpolation passed to SQL execute()",
                )

        for kw in node.keywords:
            if kw.arg and SENSITIVE_VAR_PATTERN.search(kw.arg):
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    val = kw.value.value
                    if len(val) >= 4 and not _is_placeholder(val):
                        self._add_finding(
                            "VULN-007",
                            kw,
                            f"Hardcoded credential keyword '{kw.arg}={redact_secret(val)}'",
                        )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            literal = node.value.value
            if len(literal) >= 4 and not _is_placeholder(literal):
                for target in node.targets:
                    var_name = self._extract_target_name(target)
                    if var_name and SENSITIVE_VAR_PATTERN.search(var_name):
                        self._add_finding(
                            "VULN-007",
                            node,
                            f"Hardcoded secret assigned to '{var_name}' ({redact_secret(literal)})",
                        )
                        break

        if self._is_dynamic_sql_expr(node.value) and self._contains_sql_keywords(node.value):
            self._add_finding(
                "VULN-004",
                node,
                "SQL statement constructed with dynamic string formatting or concatenation",
            )

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            literal = node.value.value
            if len(literal) >= 4 and not _is_placeholder(literal):
                var_name = self._extract_target_name(node.target)
                if var_name and SENSITIVE_VAR_PATTERN.search(var_name):
                    self._add_finding(
                        "VULN-007",
                        node,
                        f"Hardcoded secret assigned to '{var_name}' ({redact_secret(literal)})",
                    )
        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        if self._contains_sql_keywords(node) and any(isinstance(v, ast.FormattedValue) for v in node.values):
            self._add_finding(
                "VULN-004",
                node,
                "SQL query constructed with an interpolated f-string",
            )
        self.generic_visit(node)

    @staticmethod
    def _extract_target_name(target: ast.AST) -> Optional[str]:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        if isinstance(target, ast.Subscript):
            if isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                return target.slice.value
        return None

    @staticmethod
    def _has_truthy_kwarg(node: ast.Call, name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == name and isinstance(kw.value, ast.Constant):
                return bool(kw.value.value is True)
        return False

    @staticmethod
    def _has_false_kwarg(node: ast.Call, name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == name and isinstance(kw.value, ast.Constant):
                return bool(kw.value.value is False)
        return False

    @staticmethod
    def _get_loader_name(node: ast.Call) -> Optional[str]:
        for kw in node.keywords:
            if kw.arg == "Loader":
                if isinstance(kw.value, ast.Attribute):
                    return kw.value.attr
                if isinstance(kw.value, ast.Name):
                    return kw.value.id
        return None

    @staticmethod
    def _is_sql_execution_call(node: ast.Call) -> bool:
        if not node.args:
            return False
        if isinstance(node.func, ast.Attribute):
            return node.func.attr in {"execute", "executemany", "executescript", "raw"}
        return False

    @staticmethod
    def _is_dynamic_sql_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in expr.values)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Mod, ast.Add)):
            return True
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            if expr.func.attr == "format":
                return True
        return False

    def _contains_sql_keywords(self, expr: ast.AST) -> bool:
        text_parts: List[str] = []
        for subnode in ast.walk(expr):
            if isinstance(subnode, ast.Constant) and isinstance(subnode.value, str):
                text_parts.append(subnode.value)
        combined = " ".join(text_parts)
        return bool(SQL_KEYWORD_PATTERN.search(combined))


def scan_secrets_and_entropy(filename: str, content: str) -> List[Finding]:
    """Scan raw text lines for known secret signatures, config credentials, and high-entropy tokens."""
    findings: List[Finding] = []
    lines = content.splitlines()
    ext = Path(filename).suffix.lower()
    is_config = ext in {".env", ".json", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".toml"} or Path(filename).name.startswith(".env")

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # 1. Known secret signatures and private key headers
        matched_secret_on_line = False
        for rule_id, label, pattern in SECRET_REGEX_PATTERNS:
            for match in pattern.finditer(line):
                rule = get_rule(rule_id)
                token = match.group(0)
                ent = shannon_entropy(token)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe_id=rule.cwe_id,
                        category=rule.category,
                        file=filename,
                        line=idx,
                        column=match.start() + 1,
                        snippet=line.rstrip("\r\n"),
                        match_detail=f"{label}: {redact_secret(token)}",
                        description=rule.description,
                        remediation=rule.remediation,
                        entropy=ent,
                    )
                )
                matched_secret_on_line = True

        # 2. Config / .env / JSON / YAML sensitive key assignments
        if is_config and not matched_secret_on_line:
            kv_match = ENV_ASSIGN_PATTERN.match(line) or YAML_JSON_KV_PATTERN.match(line)
            if kv_match:
                key_name = kv_match.group(1).strip()
                raw_val = kv_match.group(2).strip().rstrip(",").strip("\"'")
                if raw_val and not _is_placeholder(raw_val) and not _looks_like_benign_token(raw_val):
                    ent = shannon_entropy(raw_val)
                    if SENSITIVE_VAR_PATTERN.search(key_name) and len(raw_val) >= 4:
                        rule = get_rule("VULN-007")
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe_id=rule.cwe_id,
                                category=rule.category,
                                file=filename,
                                line=idx,
                                column=line.find(raw_val) + 1 if raw_val in line else 1,
                                snippet=line.rstrip("\r\n"),
                                match_detail=f"Credential configured for '{key_name}' ({redact_secret(raw_val)})",
                                description=rule.description,
                                remediation=rule.remediation,
                                entropy=ent,
                            )
                        )
                        continue
                    if len(raw_val) >= 20 and ent >= 3.8:
                        rule = get_rule("VULN-008")
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe_id=rule.cwe_id,
                                category=rule.category,
                                file=filename,
                                line=idx,
                                column=line.find(raw_val) + 1 if raw_val in line else 1,
                                snippet=line.rstrip("\r\n"),
                                match_detail=f"High-entropy value for '{key_name}' (entropy={ent:.2f}, {redact_secret(raw_val)})",
                                description=rule.description,
                                remediation=rule.remediation,
                                entropy=ent,
                            )
                        )
                        continue

        # 3. High-entropy quoted string literals across any supported file
        if not matched_secret_on_line:
            for qmatch in QUOTED_LITERAL_PATTERN.finditer(line):
                literal = qmatch.group(2)
                if _is_placeholder(literal) or _looks_like_benign_token(literal):
                    continue
                ent = shannon_entropy(literal)
                if len(literal) >= 20 and ent >= 3.85:
                    rule = get_rule("VULN-008")
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe_id=rule.cwe_id,
                            category=rule.category,
                            file=filename,
                            line=idx,
                            column=qmatch.start() + 1,
                            snippet=line.rstrip("\r\n"),
                            match_detail=f"High-entropy literal (entropy={ent:.2f}, {redact_secret(literal)})",
                            description=rule.description,
                            remediation=rule.remediation,
                            entropy=ent,
                        )
                    )

    return findings


def _deduplicate_findings(findings: List[Finding]) -> List[Finding]:
    """Deduplicate identical rule hits and suppress generic entropy hits shadowed by credential rules."""
    credential_lines: Set[Tuple[str, int]] = {
        (item.file, item.line)
        for item in findings
        if item.rule_id in {"VULN-005", "VULN-006", "VULN-007"}
    }
    seen: Set[Tuple[str, int, str]] = set()
    unique: List[Finding] = []
    for item in findings:
        if item.rule_id == "VULN-008" and (item.file, item.line) in credential_lines:
            continue
        key = (item.file, item.line, item.rule_id)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id))
    return unique


def calculate_summary(
    findings: List[Finding],
    files_scanned: int,
    lines_scanned: int,
) -> Dict[str, Any]:
    """Compute risk score (0-100), security grade (A-F), and severity counts."""
    counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    raw_score = 0
    for finding in findings:
        sev = finding.severity
        if sev in counts:
            counts[sev] += 1
        raw_score += SEVERITY_WEIGHTS.get(sev, 0)

    risk_score = min(100, raw_score)
    if risk_score == 0:
        grade = "A"
    elif risk_score <= 15:
        grade = "B"
    elif risk_score <= 39:
        grade = "C"
    elif risk_score <= 69:
        grade = "D"
    else:
        grade = "F"

    status = "PASS" if len(findings) == 0 else ("CRITICAL" if counts["CRITICAL"] > 0 else "WARN")

    return {
        "grade": grade,
        "risk_score": risk_score,
        "status": status,
        "total_findings": len(findings),
        "critical_high_count": counts["CRITICAL"] + counts["HIGH"],
        "severity_counts": counts,
        "files_scanned": files_scanned,
        "lines_scanned": lines_scanned,
    }


def scan_code(
    code: str,
    filename: str = "snippet.py",
    min_severity: str = "LOW",
) -> Dict[str, Any]:
    """Analyze a single source or configuration string and return a structured scan report."""
    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 1)
    lines = code.splitlines()
    raw_findings: List[Finding] = []
    errors: List[str] = []

    is_python = Path(filename).suffix.lower() == ".py"
    if is_python:
        try:
            tree = ast.parse(code, filename=filename)
            visitor = PythonSecurityVisitor(filename=filename, source_lines=lines)
            visitor.visit(tree)
            raw_findings.extend(visitor.findings)
        except SyntaxError as exc:
            errors.append(f"{filename}:{exc.lineno or 1}: Python syntax error: {exc.msg}")

    raw_findings.extend(scan_secrets_and_entropy(filename=filename, content=code))
    deduped = _deduplicate_findings(raw_findings)
    filtered = [
        item for item in deduped if SEVERITY_ORDER.get(item.severity, 0) >= min_rank
    ]

    summary = calculate_summary(filtered, files_scanned=1, lines_scanned=len(lines))
    return {
        "target": filename,
        "summary": summary,
        "findings": [item.to_dict() for item in filtered],
        "rules_count": len(RULES),
        "rules": list_rules(),
        "errors": errors,
    }


def _collect_target_files(targets: Iterable[str]) -> List[Path]:
    """Resolve file and directory paths into a sorted list of scannable files."""
    collected: List[Path] = []
    seen_paths: Set[Path] = set()

    for raw_target in targets:
        path = Path(raw_target)
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {raw_target}")
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                collected.append(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if any(part in IGNORED_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    suffix = child.suffix.lower()
                    if suffix in SUPPORTED_EXTENSIONS or child.name.startswith(".env"):
                        resolved = child.resolve()
                        if resolved not in seen_paths:
                            seen_paths.add(resolved)
                            collected.append(child)

    return collected


def scan_paths(
    targets: Iterable[str],
    min_severity: str = "LOW",
) -> Dict[str, Any]:
    """Scan one or more files or directories and return an aggregated scan report."""
    target_list = list(targets)
    files = _collect_target_files(target_list)
    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 1)

    all_findings: List[Finding] = []
    errors: List[str] = []
    total_lines = 0

    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{file_path}: Unable to read file: {exc}")
            continue

        lines = content.splitlines()
        total_lines += len(lines)
        display_name = str(file_path)

        if file_path.suffix.lower() == ".py":
            try:
                tree = ast.parse(content, filename=display_name)
                visitor = PythonSecurityVisitor(filename=display_name, source_lines=lines)
                visitor.visit(tree)
                all_findings.extend(visitor.findings)
            except SyntaxError as exc:
                errors.append(f"{display_name}:{exc.lineno or 1}: Python syntax error: {exc.msg}")

        all_findings.extend(scan_secrets_and_entropy(filename=display_name, content=content))

    deduped = _deduplicate_findings(all_findings)
    filtered = [
        item for item in deduped if SEVERITY_ORDER.get(item.severity, 0) >= min_rank
    ]

    summary = calculate_summary(
        filtered,
        files_scanned=len(files),
        lines_scanned=total_lines,
    )
    return {
        "target": ", ".join(target_list),
        "summary": summary,
        "findings": [item.to_dict() for item in filtered],
        "rules_count": len(RULES),
        "rules": list_rules(),
        "errors": errors,
    }
