# VulnScan-StaticAudit

**VulnScan-StaticAudit** is a zero-dependency Python static security code and secret scanner packaged with a command-line interface, a Vercel Python serverless API, and an interactive web audit dashboard.

- **Live Demo:** `https://vulnscan-staticaudit.vercel.app` *(replace with your deployed Vercel URL)*

---

## Architecture Overview

The scanning core is built exclusively with Python 3 standard library modules (`ast`, `re`, `math`, `json`, `argparse`, `pathlib`, `dataclasses`, `unittest`) and requires zero third-party Python packages.

| Component | Purpose |
| --- | --- |
| `rules.py` | Security rule catalog (`VULN-001`–`VULN-012`), severity weights, CWE mappings, and remediation guidance. |
| `scanner.py` | Python `ast.NodeVisitor` inspection engine, regex credential matcher, Shannon entropy calculator, and risk scorer (`0`–`100`, Grade `A`–`F`). |
| `reporter.py` | Formats scan output into structured JSON and Markdown audit reports. |
| `cli.py` | `argparse` CLI supporting single files, recursive directory scans, `--min-severity`, `--json-out`, `--md-out`, and `--fail-on-high`. |
| `api/scan.py` | Vercel Python serverless handler (`BaseHTTPRequestHandler`) serving `POST /api/scan` with CORS and payload validation. |
| `public/` | Dependency-free HTML5, CSS3, and vanilla JavaScript interactive security dashboard (`index.html`, `styles.css`, `app.js`). |
| `vercel.json` | Routes `/api/scan` to `api/scan.py` and serves static assets from `public/`. |
| `sample_targets/` | Sample `vulnerable_app.py` and `sample.env` fixtures for CLI verification. |
| `test_vulnscan.py` | Automated `unittest` suite validating AST checks, entropy thresholds, line accuracy, grading, reports, and CLI exit codes. |

---

## Detection Rules & CWE Matrix

| Rule ID | Title | Severity | CWE | Method |
| --- | --- | --- | --- | --- |
| `VULN-001` | Arbitrary Code Execution via `eval()` or `exec()` | CRITICAL | `CWE-95` | AST |
| `VULN-002` | OS Command Injection via Shell Execution (`os.system`, `shell=True`) | CRITICAL | `CWE-78` | AST |
| `VULN-003` | Insecure Deserialization (`pickle`, `marshal`, unsafe `yaml.load`) | CRITICAL | `CWE-502` | AST |
| `VULN-004` | SQL Injection via Dynamic String Formatting | CRITICAL | `CWE-89` | AST |
| `VULN-005` | Exposed API Key, Cloud Token, JWT, or Credentialed URI | CRITICAL | `CWE-798` | Regex |
| `VULN-006` | Embedded Private Key Material (PEM Header) | CRITICAL | `CWE-321` | Regex |
| `VULN-007` | Hardcoded Password or Sensitive Credential Assignment | HIGH | `CWE-798` | AST / Config |
| `VULN-008` | High-Entropy Secret String Detected (Shannon Entropy) | HIGH | `CWE-798` | Entropy |
| `VULN-009` | Weak Cryptographic Hash Algorithm (`MD5` / `SHA-1`) | MEDIUM | `CWE-327` | AST |
| `VULN-010` | TLS Certificate Verification Disabled (`verify=False`) | HIGH | `CWE-295` | AST |
| `VULN-011` | Framework Debug Mode Enabled (`debug=True`) | MEDIUM | `CWE-489` | AST |
| `VULN-012` | Insecure Temporary File Creation (`tempfile.mktemp`) | LOW | `CWE-377` | AST |

---

## CLI Usage

Scan the bundled sample targets directory:

```bash
python3 cli.py sample_targets/
```

Filter by minimum severity and export JSON and Markdown audit reports:

```bash
python3 cli.py sample_targets/ --min-severity MEDIUM --json-out audit.json --md-out audit.md
```

Enforce a CI/CD pipeline gate (exits with status code `1` if `HIGH` or `CRITICAL` issues are found):

```bash
python3 cli.py src/ --fail-on-high
```

---

## Local Preview & Vercel Deployment

### Local Development Preview

Start the local server (serves `public/` and routes `POST /api/scan` to `scanner.py`):

```bash
npm run dev
```

Open `http://localhost:3000` in your browser.

### Vercel Deployment

Deploy directly with the Vercel CLI using `vercel.json`:

```bash
vercel --prod
```

---

## Automated Unit Tests

Run the full `unittest` suite:

```bash
python3 -m unittest test_vulnscan.py -v
```
