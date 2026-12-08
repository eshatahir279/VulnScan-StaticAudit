(() => {
  "use strict";

  const PRESETS = {
    flask: {
      filename: "vulnerable_app.py",
      code: [
        "import hashlib",
        "import os",
        "import pickle",
        "import sqlite3",
        "import subprocess",
        "import requests",
        "import yaml",
        "from flask import Flask, request",
        "",
        "app = Flask(__name__)",
        "app.config['SECRET_KEY'] = 'dev-flask-secret-998811'",
        "",
        "@app.route('/user')",
        "def get_user():",
        "    user_id = request.args.get('id', '1')",
        "    conn = sqlite3.connect('users.db')",
        "    cursor = conn.cursor()",
        "    query = f\"SELECT id, email FROM users WHERE id = {user_id}\"",
        "    cursor.execute(query)",
        "    return {'rows': cursor.fetchall()}",
        "",
        "@app.route('/run')",
        "def run_diagnostics():",
        "    host = request.args.get('host', 'localhost')",
        "    subprocess.run(f'ping -c 1 {host}', shell=True)",
        "    expr = request.args.get('expr', '1 + 1')",
        "    return {'result': eval(expr)}",
        "",
        "def load_session(blob):",
        "    config = yaml.load(blob)",
        "    return pickle.loads(blob)",
        "",
        "def legacy_hash(token):",
        "    resp = requests.get('https://internal.example/check', verify=False)",
        "    return hashlib.md5(token.encode()).hexdigest(), resp.status_code",
        "",
        "if __name__ == '__main__':",
        "    app.run(debug=True)",
      ].join("\n"),
    },
    secrets: {
      filename: ".env",
      code: [
        "# Deployment environment configuration sample",
        "APP_ENV=production",
        "AWS_ACCESS_KEY_ID=sample_stripe_demo_token_000",
        "GITHUB_TOKEN=sample_stripe_demo_token_000",
        "STRIPE_SECRET_KEY=sample_key_placeholder_for_demo_only",
        "DATABASE_URL=postgres://admin:P4ssw0rdProd99@db.internal:5432/billing",
        "JWT_SIGNING_SECRET=Q9xK4mP8rT2vW7yZ1aB5cD8eF3gH6jK9lMnP2qR5sT8u",
        "SERVICE_WEBHOOK_SECRET=9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e",
        "AUTH_JWT_SAMPLE=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "SIGNING_PRIVATE_KEY=sample_stripe_demo_token_000",
      ].join("\n"),
    },
    clean: {
      filename: "vulnerable_app.py",
      code: [
        "import ast",
        "import hashlib",
        "import json",
        "import os",
        "import sqlite3",
        "import subprocess",
        "import tempfile",
        "import yaml",
        "",
        "SECRET_KEY = os.environ.get('APP_SECRET_KEY', '')",
        "",
        "def fetch_user(conn, user_id):",
        "    cursor = conn.cursor()",
        "    cursor.execute('SELECT id, email FROM users WHERE id = ?', (user_id,))",
        "    return cursor.fetchall()",
        "",
        "def run_safe_check(target_host):",
        "    return subprocess.run(['ping', '-c', '1', target_host], check=True, shell=False)",
        "",
        "def parse_config(raw_yaml, raw_literal):",
        "    parsed_yaml = yaml.safe_load(raw_yaml)",
        "    parsed_literal = ast.literal_eval(raw_literal)",
        "    return parsed_yaml, parsed_literal",
        "",
        "def hash_payload(payload_bytes):",
        "    return hashlib.sha256(payload_bytes).hexdigest()",
        "",
        "def create_workfile():",
        "    return tempfile.NamedTemporaryFile(delete=False)",
      ].join("\n"),
    },
  };

  const state = {
    report: null,
    activeSeverity: "ALL",
    searchQuery: "",
    focusedLine: null,
    isLoading: false,
  };

  const els = {
    codeInput: document.getElementById("code-input"),
    editorGutter: document.getElementById("editor-gutter"),
    editorStats: document.getElementById("editor-stats"),
    filenameSelect: document.getElementById("filename-select"),
    scanBtn: document.getElementById("scan-btn"),
    headerScanBtn: document.getElementById("header-scan-btn"),
    clearBtn: document.getElementById("clear-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    findingsList: document.getElementById("findings-list"),
    findingsCountMeta: document.getElementById("findings-count-meta"),
    findingSearch: document.getElementById("finding-search"),
    errorBanner: document.getElementById("error-banner"),
    parserBanner: document.getElementById("parser-banner"),
    rulesTableBody: document.getElementById("rules-table-body"),
    kpiGrade: document.getElementById("kpi-grade"),
    kpiStatusBadge: document.getElementById("kpi-status-badge"),
    kpiGradeMeta: document.getElementById("kpi-grade-meta"),
    kpiScore: document.getElementById("kpi-score"),
    riskMeterFill: document.getElementById("risk-meter-fill"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiCoverage: document.getElementById("kpi-coverage"),
    kpiUrgent: document.getElementById("kpi-urgent"),
    kpiBreakdown: document.getElementById("kpi-breakdown"),
  };

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function severityClass(severity) {
    const key = String(severity || "").toUpperCase();
    if (key === "CRITICAL") return "sev-critical";
    if (key === "HIGH") return "sev-high";
    if (key === "MEDIUM") return "sev-medium";
    if (key === "LOW") return "sev-low";
    if (key === "PASS") return "sev-pass";
    return "sev-neutral";
  }

  function updateEditorGutter() {
    const text = els.codeInput.value;
    const lines = text.split("\n");
    const lineCount = Math.max(1, lines.length);
    const flaggedLines = new Set(
      (state.report && Array.isArray(state.report.findings) ? state.report.findings : []).map(
        (f) => f.line
      )
    );

    const gutterHtml = [];
    for (let i = 1; i <= lineCount; i += 1) {
      const classes = ["gutter-line"];
      if (flaggedLines.has(i)) classes.push("is-flagged");
      if (state.focusedLine === i) classes.push("is-focused");
      gutterHtml.push(`<span class="${classes.join(" ")}">${i}</span>`);
    }
    els.editorGutter.innerHTML = gutterHtml.join("");
    els.editorStats.textContent = `${lineCount} ${lineCount === 1 ? "line" : "lines"} · ${text.length} chars`;
  }

  function syncScroll() {
    els.editorGutter.scrollTop = els.codeInput.scrollTop;
  }

  function jumpToLine(lineNum) {
    const lines = els.codeInput.value.split("\n");
    const clamped = Math.max(1, Math.min(lineNum, lines.length));
    let charIndex = 0;
    for (let i = 0; i < clamped - 1; i += 1) {
      charIndex += lines[i].length + 1;
    }
    const lineLength = (lines[clamped - 1] || "").length;
    state.focusedLine = clamped;
    updateEditorGutter();

    els.codeInput.focus();
    els.codeInput.setSelectionRange(charIndex, charIndex + lineLength);
    const approxLineHeight = 21.45;
    const targetTop = Math.max(0, (clamped - 4) * approxLineHeight);
    els.codeInput.scrollTop = targetTop;
    syncScroll();
  }

  function renderKpis(report) {
    if (!report || !report.summary) {
      els.kpiGrade.textContent = "--";
      els.kpiStatusBadge.className = "sev-badge sev-neutral";
      els.kpiStatusBadge.textContent = "READY";
      els.kpiGradeMeta.textContent = "Awaiting scan input";
      els.kpiScore.textContent = "0";
      els.riskMeterFill.style.width = "0%";
      els.riskMeterFill.style.backgroundColor = "var(--sev-pass-fg)";
      els.kpiTotal.textContent = "0";
      els.kpiCoverage.textContent = "0 files · 0 lines";
      els.kpiUrgent.textContent = "0";
      els.kpiBreakdown.textContent = "0 Critical · 0 High · 0 Med · 0 Low";
      return;
    }

    const s = report.summary;
    const counts = s.severity_counts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

    els.kpiGrade.textContent = s.grade;
    els.kpiScore.textContent = String(s.risk_score);
    els.riskMeterFill.style.width = `${Math.min(100, Math.max(0, s.risk_score))}%`;

    if (s.total_findings === 0) {
      els.kpiStatusBadge.className = "sev-badge sev-pass";
      els.kpiStatusBadge.textContent = "PASS";
      els.kpiGradeMeta.textContent = "No static vulnerabilities detected";
      els.riskMeterFill.style.backgroundColor = "var(--sev-pass-fg)";
    } else if (counts.CRITICAL > 0) {
      els.kpiStatusBadge.className = "sev-badge sev-critical";
      els.kpiStatusBadge.textContent = "CRITICAL";
      els.kpiGradeMeta.textContent = "Immediate remediation recommended";
      els.riskMeterFill.style.backgroundColor = "var(--sev-critical-fg)";
    } else if (counts.HIGH > 0) {
      els.kpiStatusBadge.className = "sev-badge sev-high";
      els.kpiStatusBadge.textContent = "HIGH RISK";
      els.kpiGradeMeta.textContent = "High-severity issues detected";
      els.riskMeterFill.style.backgroundColor = "var(--sev-high-fg)";
    } else {
      els.kpiStatusBadge.className = "sev-badge sev-medium";
      els.kpiStatusBadge.textContent = "REVIEW";
      els.kpiGradeMeta.textContent = "Medium or low findings detected";
      els.riskMeterFill.style.backgroundColor = "var(--sev-medium-fg)";
    }

    els.kpiTotal.textContent = String(s.total_findings);
    els.kpiCoverage.textContent = `${s.files_scanned} file · ${s.lines_scanned} lines`;
    els.kpiUrgent.textContent = String(s.critical_high_count || 0);
    els.kpiBreakdown.textContent = `${counts.CRITICAL || 0} Critical · ${counts.HIGH || 0} High · ${counts.MEDIUM || 0} Med · ${counts.LOW || 0} Low`;
  }

  function renderRulesTable(rules) {
    if (!Array.isArray(rules) || rules.length === 0) {
      return;
    }
    els.rulesTableBody.innerHTML = rules
      .map(
        (rule) => `
          <tr>
            <td class="mono">${escapeHtml(rule.rule_id)}</td>
            <td>${escapeHtml(rule.title)}</td>
            <td><span class="sev-badge ${severityClass(rule.severity)}">${escapeHtml(rule.severity)}</span></td>
            <td class="mono">${escapeHtml(rule.cwe_id)}</td>
            <td>${escapeHtml(rule.category)}</td>
          </tr>
        `
      )
      .join("");
  }

  function getFilteredFindings() {
    if (!state.report || !Array.isArray(state.report.findings)) {
      return [];
    }
    const query = state.searchQuery.trim().toLowerCase();
    return state.report.findings.filter((item) => {
      if (state.activeSeverity !== "ALL" && item.severity !== state.activeSeverity) {
        return false;
      }
      if (!query) return true;
      const haystack = [
        item.rule_id,
        item.title,
        item.cwe_id,
        item.category,
        item.match_detail,
        item.snippet,
        `line ${item.line}`,
        String(item.line),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }

  function renderFindings() {
    if (state.isLoading) {
      els.findingsCountMeta.textContent = "Scanning...";
      els.findingsList.innerHTML = [1, 2, 3]
        .map(() => '<div class="skeleton-row" aria-hidden="true"></div>')
        .join("");
      return;
    }

    if (!state.report) {
      els.findingsCountMeta.textContent = "0 visible";
      els.findingsList.innerHTML = `
        <div class="state-card">
          <span class="sev-badge sev-neutral">IDLE</span>
          <h3>Ready to Scan</h3>
          <p>Select a sample preset or paste Python or configuration code, then click Scan Code.</p>
        </div>
      `;
      return;
    }

    const total = state.report.findings.length;
    const visible = getFilteredFindings();
    els.findingsCountMeta.textContent = `${visible.length} of ${total} shown`;

    if (total === 0) {
      els.findingsList.innerHTML = `
        <div class="state-card state-pass">
          <span class="sev-badge sev-pass">PASS</span>
          <h3>Clean Security Audit</h3>
          <p>Zero vulnerabilities, insecure APIs, or high-entropy secrets detected in ${escapeHtml(state.report.target)}.</p>
        </div>
      `;
      return;
    }

    if (visible.length === 0) {
      els.findingsList.innerHTML = `
        <div class="state-card">
          <span class="sev-badge sev-neutral">FILTERED</span>
          <h3>No Matching Findings</h3>
          <p>No findings match the current severity filter or search query.</p>
        </div>
      `;
      return;
    }

    els.findingsList.innerHTML = visible
      .map((item, idx) => {
        const isFirst = idx === 0;
        const entropyText =
          typeof item.entropy === "number" ? ` · Entropy ${item.entropy.toFixed(2)}` : "";
        return `
          <article class="finding-card${isFirst ? " is-open" : ""}" data-line="${item.line}">
            <button
              type="button"
              class="finding-toggle"
              aria-expanded="${isFirst ? "true" : "false"}"
            >
              <div class="finding-toggle-left">
                <div class="finding-top-meta">
                  <span class="sev-badge ${severityClass(item.severity)}">${escapeHtml(item.severity)}</span>
                  <span class="cwe-tag">${escapeHtml(item.cwe_id)}</span>
                  <span class="finding-meta-text mono">${escapeHtml(item.rule_id)} · Line ${item.line}${entropyText}</span>
                </div>
                <h3 class="finding-title">${escapeHtml(item.title)}</h3>
              </div>
              <span class="finding-chevron" aria-hidden="true">▾</span>
            </button>
            <div class="finding-body">
              <pre class="finding-snippet mono">${escapeHtml(item.snippet || item.match_detail)}</pre>
              <div class="finding-section">
                <div class="finding-section-label">Detection Detail</div>
                <p>${escapeHtml(item.match_detail)}</p>
              </div>
              <div class="finding-section">
                <div class="finding-section-label">Security Impact</div>
                <p>${escapeHtml(item.description)}</p>
              </div>
              <div class="finding-section">
                <div class="finding-section-label">Remediation</div>
                <p>${escapeHtml(item.remediation)}</p>
              </div>
              <div class="finding-footer-actions">
                <span class="finding-meta-text mono">${escapeHtml(item.file)}:${item.line}:${item.column}</span>
                <button type="button" class="btn btn-secondary jump-line-btn" data-line="${item.line}">
                  Jump to Line ${item.line}
                </button>
              </div>
            </div>
          </article>
        `;
      })
      .join("");
  }

  function showError(message) {
    if (!message) {
      els.errorBanner.hidden = true;
      els.errorBanner.textContent = "";
      return;
    }
    els.errorBanner.hidden = false;
    els.errorBanner.textContent = message;
  }

  function showParserNotices(errors) {
    if (!Array.isArray(errors) || errors.length === 0) {
      els.parserBanner.hidden = true;
      els.parserBanner.textContent = "";
      return;
    }
    els.parserBanner.hidden = false;
    els.parserBanner.textContent = `Parser notice: ${errors.join(" | ")}`;
  }

  async function runScan() {
    const code = els.codeInput.value;
    const filename = els.filenameSelect.value || "sample.py";
    showError("");
    showParserNotices([]);

    if (!code.trim()) {
      state.report = null;
      state.focusedLine = null;
      renderKpis(null);
      updateEditorGutter();
      renderFindings();
      els.exportJsonBtn.disabled = true;
      els.exportMdBtn.disabled = true;
      showError("Enter or load source code before running a scan.");
      return;
    }

    state.isLoading = true;
    els.scanBtn.disabled = true;
    els.headerScanBtn.disabled = true;
    renderFindings();

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, filename, min_severity: "LOW" }),
      });

      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || `Scan request failed with status ${response.status}`);
      }

      state.report = payload;
      state.focusedLine = null;
      renderKpis(payload);
      renderRulesTable(payload.rules);
      showParserNotices(payload.errors);
      updateEditorGutter();
      els.exportJsonBtn.disabled = false;
      els.exportMdBtn.disabled = false;
    } catch (err) {
      showError(err instanceof Error ? err.message : "Unable to reach scan service.");
    } finally {
      state.isLoading = false;
      els.scanBtn.disabled = false;
      els.headerScanBtn.disabled = false;
      renderFindings();
    }
  }

  function buildClientMarkdown(report) {
    if (report.markdown) {
      return report.markdown;
    }
    const s = report.summary || {};
    const lines = [
      "# VulnScan-StaticAudit Security Report",
      "",
      `- **Target:** \`${report.target || ""}\``,
      `- **Security Grade:** \`${s.grade || "A"}\``,
      `- **Risk Score:** \`${s.risk_score || 0} / 100\``,
      `- **Total Findings:** \`${s.total_findings || 0}\``,
      "",
    ];
    (report.findings || []).forEach((f, idx) => {
      lines.push(
        `### ${idx + 1}. [${f.severity}] ${f.title} (\`${f.rule_id}\` · \`${f.cwe_id}\`)`,
        `- **Location:** \`${f.file}:${f.line}\``,
        `- **Detection:** ${f.match_detail}`,
        "",
        "```python",
        f.snippet || "",
        "```",
        "",
        `**Remediation:** ${f.remediation}`,
        ""
      );
    });
    return lines.join("\n");
  }

  function triggerDownload(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  }

  function loadPreset(presetKey) {
    const preset = PRESETS[presetKey];
    if (!preset) return;
    document.querySelectorAll(".preset-btn").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.preset === presetKey);
    });
    els.filenameSelect.value = preset.filename;
    els.codeInput.value = preset.code;
    state.focusedLine = null;
    updateEditorGutter();
    runScan();
  }

  // Event wiring
  els.codeInput.addEventListener("input", () => {
    state.focusedLine = null;
    updateEditorGutter();
  });
  els.codeInput.addEventListener("scroll", syncScroll);
  els.codeInput.addEventListener("keydown", (event) => {
    if (event.key === "Tab") {
      event.preventDefault();
      const start = els.codeInput.selectionStart;
      const end = els.codeInput.selectionEnd;
      const value = els.codeInput.value;
      els.codeInput.value = value.slice(0, start) + "    " + value.slice(end);
      els.codeInput.selectionStart = els.codeInput.selectionEnd = start + 4;
      updateEditorGutter();
    }
  });

  els.scanBtn.addEventListener("click", runScan);
  els.headerScanBtn.addEventListener("click", runScan);

  els.clearBtn.addEventListener("click", () => {
    els.codeInput.value = "";
    state.report = null;
    state.focusedLine = null;
    showError("");
    showParserNotices([]);
    renderKpis(null);
    updateEditorGutter();
    renderFindings();
    els.exportJsonBtn.disabled = true;
    els.exportMdBtn.disabled = true;
    document.querySelectorAll(".preset-btn").forEach((btn) => btn.classList.remove("is-active"));
  });

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => loadPreset(btn.dataset.preset));
  });

  document.querySelectorAll(".filter-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".filter-tab").forEach((el) => el.classList.remove("is-active"));
      tab.classList.add("is-active");
      state.activeSeverity = tab.dataset.severity || "ALL";
      renderFindings();
    });
  });

  els.findingSearch.addEventListener("input", (event) => {
    state.searchQuery = event.target.value || "";
    renderFindings();
  });

  els.findingsList.addEventListener("click", (event) => {
    const jumpBtn = event.target.closest(".jump-line-btn");
    if (jumpBtn) {
      const line = Number.parseInt(jumpBtn.dataset.line || "1", 10);
      jumpToLine(line);
      return;
    }

    const toggle = event.target.closest(".finding-toggle");
    if (toggle) {
      const card = toggle.closest(".finding-card");
      if (!card) return;
      const willOpen = !card.classList.contains("is-open");
      card.classList.toggle("is-open", willOpen);
      toggle.setAttribute("aria-expanded", willOpen ? "true" : "false");
    }
  });

  els.exportJsonBtn.addEventListener("click", () => {
    if (!state.report) return;
    const exportPayload = {
      tool: "VulnScan-StaticAudit",
      target: state.report.target,
      summary: state.report.summary,
      findings: state.report.findings,
      errors: state.report.errors || [],
    };
    triggerDownload(
      JSON.stringify(exportPayload, null, 2),
      "vulnscan-report.json",
      "application/json"
    );
  });

  els.exportMdBtn.addEventListener("click", () => {
    if (!state.report) return;
    triggerDownload(
      buildClientMarkdown(state.report),
      "vulnscan-report.md",
      "text/markdown"
    );
  });

  // Initial load with the Vulnerable Flask Route preset
  loadPreset("flask");
})();
