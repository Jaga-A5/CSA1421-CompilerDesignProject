// VulnX 2.0 Frontend Controller
const API_BASE = window.location.protocol === 'file:' ? 'http://localhost:5000/api' : '/api';

let currentScanData = null;
let severityChartInstance = null;
let trendChartInstance = null;

const SAMPLE_PYTHON_CODE = `# VulnX Demo: Bugs, Compiler Errors & Unsafe Code Detected Before Testing
import hashlib
import os
import random
import sys  # Bug: Unused import

def calculate_timeout():
    base = 10 * 60  # Compiler Optimization: Constant folding (600)
    return base
    extra = 99      # Bug: Unreachable dead code after return

def buggy_formatter(count):
    # Bug: Type mismatch (str + int)
    msg = "Count: " + 5
    return msg

def process_user_input(user_data):
    # Unsafe 1: SQL Injection (Taint flow + AST)
    query = "SELECT * FROM users WHERE name = '" + user_data + "'"
    cursor.execute(query)

    # Unsafe 2: Hardcoded Credential
    password = "SuperSecretPassword123"

    # Unsafe 3: Weak Hash (MD5)
    hash_value = hashlib.md5(user_data.encode()).hexdigest()

    # Unsafe 4: Insecure Random
    session_id = random.random()

    return hash_value

print("Timeout configured:", calculate_timeout(), "seconds")
`;

document.addEventListener('DOMContentLoaded', () => {
    if (window.mermaid) {
        mermaid.initialize({ startOnLoad: true, theme: 'dark' });
    }
    bindNavigation();
    bindIDEControls();
    bindDashboardControls();
    loadDashboard();
});

function showToast(msg, isError = false) {
    const container = document.getElementById('toast-container');
    const div = document.createElement('div');
    div.className = `toast ${isError ? 'error' : ''}`;
    div.textContent = msg;
    container.appendChild(div);
    setTimeout(() => div.remove(), 3500);
}

function setLoading(show, text = 'Running Compiler & Security Pipeline...') {
    document.getElementById('loading-text').textContent = text;
    document.getElementById('loading-overlay').classList.toggle('hidden', !show);
}

function authHeaders(extra = {}) {
    return { ...extra };
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    const d = document.createElement('div');
    d.textContent = String(text);
    return d.innerHTML;
}

// Navigation
function switchView(viewName) {
    document.querySelectorAll('.nav-item').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-section').forEach(sec => {
        sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (viewName === 'dashboard') loadDashboard();
    if (viewName === 'reports') loadReports();
    if (viewName === 'settings') loadHealthStatus();
}
window.switchView = switchView;

function bindNavigation() {
    document.querySelectorAll('.nav-item').forEach(btn => {
        btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('.subtab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.subtab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.subtab-content').forEach(c => c.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById(`subtab-${btn.dataset.subtab}`).classList.add('active');
        });
    });
}

// IDE Controls
function bindIDEControls() {
    const codeInput = document.getElementById('code-input');
    codeInput.value = SAMPLE_PYTHON_CODE;

    document.getElementById('load-sample-btn').addEventListener('click', () => {
        codeInput.value = SAMPLE_PYTHON_CODE;
        document.getElementById('file-name').value = 'sample_app.py';
        showToast('Sample Python code loaded.');
    });

    document.getElementById('file-upload-input').addEventListener('change', async (e) => {
        const file = e.target.files[0];
        if (!file) return;
        const text = await file.text();
        codeInput.value = text;
        document.getElementById('file-name').value = file.name;
        showToast(`Loaded ${file.name} into IDE.`);
    });

    document.getElementById('run-code-btn').addEventListener('click', runCodeInIDE);
    document.getElementById('analyze-btn').addEventListener('click', compileAndScan);

    document.getElementById('copy-safe-code-btn').addEventListener('click', () => {
        const safeText = document.getElementById('safe-code-display').textContent;
        navigator.clipboard.writeText(safeText);
        showToast('Safe code copied to clipboard.');
    });

    document.getElementById('apply-safe-code-btn').addEventListener('click', () => {
        if (!currentScanData || !currentScanData.safe_code) return;
        codeInput.value = currentScanData.safe_code;
        showToast('Safe code applied to editor. Re-run Compile & Scan to verify.');
    });

    document.getElementById('vuln-search').addEventListener('input', renderFilteredFindings);
    document.getElementById('vuln-sev-filter').addEventListener('change', renderFilteredFindings);

    document.getElementById('download-pdf-btn').addEventListener('click', () => {
        if (currentScanData) window.open(`${API_BASE}/reports/${currentScanData.scan.id}?format=pdf&download=true`, '_blank');
    });
    document.getElementById('download-json-btn').addEventListener('click', () => {
        if (currentScanData) window.open(`${API_BASE}/reports/${currentScanData.scan.id}?format=json&download=true`, '_blank');
    });

    document.getElementById('ai-ask-btn').addEventListener('click', askAIAssistant);
}

function encodeCodeBase64(str) {
    return btoa(unescape(encodeURIComponent(str)));
}

async function runCodeInIDE() {
    const code = document.getElementById('code-input').value;
    if (!code.trim()) return showToast('Enter code to run.', true);

    const outEl = document.getElementById('execution-output');
    const metaEl = document.getElementById('exec-meta');
    outEl.textContent = 'Executing in isolated Python sandbox...';

    const stdinVal = document.getElementById('ide-stdin-input')?.value || '';
    try {
        const res = await fetch(`${API_BASE}/compiler/run`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ code_b64: encodeCodeBase64(code), stdin: stdinVal }),
        });
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
            outEl.textContent = `Server returned HTTP ${res.status} (non-JSON). If Render is restarting, please wait a few seconds and try again.`;
            return showToast('Server is warming up or returned an unexpected response.', true);
        }
        const data = await res.json();
        if (!res.ok || !data.success) {
            outEl.textContent = data.error || 'Execution failed.';
            return showToast(data.error || 'Execution error', true);
        }
        const exe = data.execution;
        metaEl.textContent = `Exit ${exe.exit_code} • ${exe.duration_ms} ms`;
        let outputText = '';
        if (exe.stdout) outputText += exe.stdout;
        if (exe.stderr) outputText += (outputText ? '\n--- STDERR ---\n' : '') + exe.stderr;
        outEl.textContent = outputText || '(Program finished with no output)';
    } catch (err) {
        outEl.textContent = `Error: ${err.message}`;
    }
}

async function compileAndScan() {
    const code = document.getElementById('code-input').value;
    if (!code.trim()) return showToast('Please enter Python source code.', true);

    const fileName = document.getElementById('file-name').value || 'untitled.py';
    const language = document.getElementById('language-select')?.value || 'auto';

    setLoading(true);
    try {
        const res = await fetch(`${API_BASE}/scan`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({
                code_b64: encodeCodeBase64(code),
                file_name: fileName,
                language,
            }),
        });
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
            outEl.textContent = `Server returned HTTP ${res.status} (non-JSON). If Render is restarting, please wait a few seconds and try again.`;
            return showToast('Server is warming up or returned an unexpected response.', true);
        }
        const data = await res.json();
        if (!res.ok || !data.success) {
            return showToast(data.error || 'Scan failed.', true);
        }
        currentScanData = data;
        renderScanResults(data);
        showToast(`Scan #${data.scan.id} complete: ${data.vulnerabilities.length} findings.`);
    } catch (err) {
        showToast(`Scan error: ${err.message}`, true);
    } finally {
        setLoading(false);
    }
}

function renderScanResults(data) {
    document.getElementById('bugs-and-unsafe-banner').classList.remove('hidden');

    // Right-side Safe Code & Score
    const safeEl = document.getElementById('safe-code-display');
    safeEl.textContent = data.safe_code || '# No changes suggested.';
    if (window.hljs) {
        safeEl.removeAttribute('data-highlighted');
        hljs.highlightElement(safeEl);
    }
    const syntaxValid = data.compiler?.syntax?.is_valid !== false;
    const scoreText = syntaxValid
        ? `Security Score: ${data.security_score}/100 (${data.risk_level})`
        : 'Security Score: Syntax Error';
    document.getElementById('side-score-badge').textContent = scoreText;
    const editorBadge = document.getElementById('editor-score-badge');
    if (editorBadge) {
        editorBadge.textContent = scoreText;
    }

    renderSideRecommendations(data.vulnerabilities);

    document.getElementById('nav-vuln-badge').textContent = data.vulnerabilities.length;
    document.getElementById('nav-taint-badge').textContent = (data.taint_flows || []).length;

    renderBugsAndUnsafeBanner(data);
    renderFilteredFindings();
    renderTaintFlows(data.taint_flows || []);
    renderTokensTable(data.compiler?.lexical || {});
    renderSyntaxAndSemantic(data.compiler?.syntax || {}, data.compiler?.semantic || {});
    renderASTVisualization(data.compiler?.ast || {});
    renderCFGAndOptimizations(data.compiler?.cfg_optimization || {});
    renderCodeComparison(document.getElementById('code-input').value, data.safe_code || '');
    populateAISelect(data.vulnerabilities);
}

let highlightedCFGFunction = null;

function setASTViewMode(mode) {
    const simpleEl = document.getElementById('astcfg-simple-view');
    const rawEl = document.getElementById('astcfg-raw-view');
    const btnSimple = document.getElementById('ast-toggle-simple');
    const btnRaw = document.getElementById('ast-toggle-raw');
    if (!simpleEl || !rawEl) return;
    const isSimple = mode === 'simple';
    simpleEl.classList.toggle('hidden', !isSimple);
    rawEl.classList.toggle('hidden', isSimple);
    if (btnSimple) btnSimple.classList.toggle('active', isSimple);
    if (btnRaw) btnRaw.classList.toggle('active', !isSimple);
}
window.setASTViewMode = setASTViewMode;

function traceTransfer(fnName) {
    highlightedCFGFunction = fnName;
    const sel = document.getElementById('cfg-fn-select');
    if (sel && fnName) sel.value = fnName;
    if (currentScanData?.compiler?.cfg_optimization) {
        renderCFGDiagram(currentScanData.compiler.cfg_optimization.functions_cfg || []);
    }
}
window.traceTransfer = traceTransfer;

function renderCFGAndOptimizations(cfgOpt) {
    const panel = document.getElementById('cfg-opt-panel');
    if (!panel) return;
    const cfgs = cfgOpt.functions_cfg || [];
    const dead = cfgOpt.dead_code || [];
    const folds = cfgOpt.constant_folding || [];
    const unused = cfgOpt.unused_imports || [];

    const astData = currentScanData?.compiler?.ast || {};
    const totalCalls = (astData.calls || []).length;
    const sensCalls = (astData.security_sensitive_ops || []).length;
    const safePct = totalCalls ? Math.round(((totalCalls - sensCalls) / totalCalls) * 100) : 100;
    const riskPct = 100 - safePct;

    renderKPICards('astcfg-kpi-row', [
        { label: 'Functions Analyzed', value: cfgs.length, pct: Math.min(100, cfgs.length * 15), color: '#3b82f6' },
        { label: 'Avg Complexity', value: cfgOpt.avg_complexity ?? 1, pct: Math.min(100, (cfgOpt.avg_complexity || 1) * 20), color: '#f59e0b' },
        { label: 'Sensitive Ops %', value: `${riskPct}%`, pct: riskPct, color: '#f43f5e' },
    ]);

    const ratioEl = document.getElementById('safe-vs-sensitive-bar');
    if (ratioEl) {
        ratioEl.innerHTML = `
            <div class="ratio-bar-track">
                <div class="ratio-safe" style="width:${safePct}%;">Safe Execution ${safePct}%</div>
                <div class="ratio-risk" style="width:${riskPct}%;">${riskPct > 12 ? `Sensitive ${riskPct}%` : ''}</div>
            </div>
        `;
    }

    const cfgHtml = cfgs.length
        ? cfgs.map(f => `
            <div class="mini-stat" style="margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <div>
                    <strong>${escapeHtml(f.function)}()</strong> (L${f.line}) &bull;
                    Complexity: <strong>${f.cyclomatic_complexity}</strong>
                </div>
                <button class="btn btn-sm btn-secondary" onclick="traceTransfer('${escapeHtml(f.function)}')">Trace Transfer</button>
            </div>
        `).join('')
        : '<p class="muted">No functions defined.</p>';

    panel.innerHTML = `
        <h4 style="margin-bottom:8px;">Function Complexity &amp; Transfer Trace</h4>
        <div style="max-height:210px;overflow-y:auto;">${cfgHtml}</div>
        <h4 style="margin-top:12px;margin-bottom:6px;">Compiler Optimization Pass</h4>
        <p class="muted">&bull; Dead Code: <strong>${dead.length}</strong> | Constant Folding: <strong>${folds.length}</strong> | Unused Imports: <strong>${unused.length}</strong></p>
        ${folds.map(c => `<p class="muted">&bull; L${c.line}: <code>${escapeHtml(c.expression)}</code> &rarr; <code>${escapeHtml(c.folded_value)}</code></p>`).join('')}
        ${unused.map(u => `<p class="muted">&bull; L${u.line}: ${escapeHtml(u.message)}</p>`).join('')}
    `;

    const fnSelect = document.getElementById('cfg-fn-select');
    if (fnSelect) {
        fnSelect.innerHTML = cfgs.length
            ? cfgs.map(f => `<option value="${escapeHtml(f.function)}">${escapeHtml(f.function)}() (L${f.line}, CC=${f.cyclomatic_complexity})</option>`).join('')
            : '<option value="">No functions</option>';
        if (cfgs.length && (!highlightedCFGFunction || !cfgs.some(f => f.function === highlightedCFGFunction))) {
            highlightedCFGFunction = cfgs[0].function;
        }
        if (highlightedCFGFunction) fnSelect.value = highlightedCFGFunction;
    }

    renderCFGDiagram(cfgs);
}

async function renderCFGDiagram(cfgs) {
    const container = document.getElementById('cfg-mermaid-container');
    if (!container || !window.mermaid || !cfgs.length) {
        if (container) container.innerHTML = '<p class="empty-msg">Run a scan to view the top-to-bottom control flow diagram.</p>';
        return;
    }

    const fn = cfgs.find(f => f.function === highlightedCFGFunction) || cfgs[0];
    const lines = [
        'flowchart TD',
        `    IN(["Entry: ${fn.function}() — Line ${fn.line}"])`,
        `    DEC{"Decision / Branch Check (Complexity = ${fn.cyclomatic_complexity})"}`,
        `    TRUE["True Path: Execute Function Body &amp; Calls"]`,
        `    FALSE["False Path: Skip / Return"]`,
        `    OUT(["Exit: ${fn.function}()"])`,
        `    IN -->|"parameters &amp; local scope"| DEC`,
        `    DEC -->|"True"| TRUE`,
        `    DEC -->|"False"| FALSE`,
        `    TRUE --> OUT`,
        `    FALSE --> OUT`,
        `    style IN fill:#1d4ed8,stroke:#2dd4bf,stroke-width:2px,color:#fff`,
        `    style DEC fill:#78350f,stroke:#f59e0b,stroke-width:2px,color:#fff`,
        `    style TRUE fill:#065f46,stroke:#2dd4bf,stroke-width:2px,color:#fff`,
        `    style FALSE fill:#334155,stroke:#94a3b8,stroke-width:2px,color:#fff`,
        `    style OUT fill:#1e293b,stroke:#2dd4bf,stroke-width:2px,color:#fff`,
    ];

    try {
        const { svg } = await mermaid.render('cfg-td-' + Date.now(), lines.join('\n'));
        container.innerHTML = svg;
        const svgEl = container.querySelector('svg');
        if (svgEl) {
            svgEl.style.maxWidth = '560px';
            svgEl.style.width = '100%';
            svgEl.style.height = 'auto';
        }
    } catch (err) {
        container.textContent = 'CFG diagram unavailable for this code.';
    }
}

function renderCodeComparison(originalCode, safeCode) {
    const origEl = document.getElementById('compare-original-code');
    const safeEl = document.getElementById('compare-safe-code');
    if (!origEl || !safeEl) return;
    origEl.textContent = originalCode;
    safeEl.textContent = safeCode;
    if (window.hljs) {
        origEl.removeAttribute('data-highlighted');
        safeEl.removeAttribute('data-highlighted');
        hljs.highlightElement(origEl);
        hljs.highlightElement(safeEl);
    }
}

function renderBugsAndUnsafeBanner(data) {
    const el = document.getElementById('bugs-and-unsafe-banner');
    if (!el) return;
    const lexErrs = data.compiler?.lexical?.errors || [];
    const synErrs = data.compiler?.syntax?.errors || [];
    const sem = data.compiler?.semantic || {};
    const cfg = data.compiler?.cfg_optimization || {};
    const vulns = data.vulnerabilities || [];

    const totalBugs = lexErrs.length + synErrs.length +
        (sem.undefined_variables || []).length +
        (sem.type_warnings || []).length +
        (sem.call_issues || []).length +
        (cfg.dead_code || []).length +
        (cfg.unused_imports || []).length;

    const bugItems = [
        ...lexErrs.map(e => `Lexical Error (L${e.line}): ${escapeHtml(e.message)}`),
        ...synErrs.map(e => `Syntax Error (L${e.line}:${e.column}): ${escapeHtml(e.message)}`),
        ...(sem.undefined_variables || []).map(u => `Undefined Variable '${escapeHtml(u.name)}' (L${u.line})`),
        ...(sem.type_warnings || []).map(t => `Type Bug (L${t.line}): ${escapeHtml(t.message)}`),
        ...(sem.call_issues || []).map(c => `Call Argument Bug (L${c.line}): ${escapeHtml(c.message)}`),
        ...(cfg.dead_code || []).map(d => `Dead Code (L${d.line}): ${escapeHtml(d.message)}`),
        ...(cfg.unused_imports || []).map(i => `Unused Import (L${i.line}): ${escapeHtml(i.message)}`),
    ];

    el.innerHTML = `
        <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;align-items:center;">
            <div>
                <strong style="color:#00f5ff;">Automated Pre-Test Developer Feedback</strong>
                <p class="muted">Detected <strong>${totalBugs}</strong> compiler/code bugs &amp; <strong>${vulns.length}</strong> unsafe security issues before manual testing.</p>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <button class="btn btn-sm btn-secondary" onclick="switchView('vulns')">View Vulnerabilities (${vulns.length})</button>
                <button class="btn btn-sm btn-secondary" onclick="switchView('taint')">View Taint Flow</button>
                <button class="btn btn-sm btn-secondary" onclick="switchView('astcfg')">View AST &amp; CFG</button>
                <span class="score-pill">${data.compiler?.syntax?.is_valid === false ? 'Security Score: Syntax Error' : `Security Score: ${data.security_score}/100 (${escapeHtml(data.risk_level)})`}</span>
            </div>
        </div>
        ${bugItems.length ? `<div style="margin-top:8px;font-size:0.85rem;color:#fbbf24;">${bugItems.map(b => `&bull; ${b}`).join('<br>')}</div>` : ''}
    `;
}

function renderSideRecommendations(vulns) {
    const container = document.getElementById('side-recommendations-list');
    if (!vulns || vulns.length === 0) {
        container.innerHTML = '<p class="empty-msg">No vulnerabilities found — code looks clean!</p>';
        return;
    }
    container.innerHTML = vulns.map(v => {
        const rec = (v.recommendations && v.recommendations[0]) || null;
        return `
            <div class="side-rec-card">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>${escapeHtml(v.finding_id)} &bull; ${escapeHtml(v.type)} (Line ${v.line})</strong>
                    <span class="vuln-severity ${v.severity.toLowerCase()}">${escapeHtml(v.severity)}</span>
                </div>
                <p style="margin:4px 0;font-size:0.83rem;"><strong>Why Unsafe:</strong> ${escapeHtml(v.explanation || v.description)}</p>
                <p style="margin:4px 0;font-size:0.83rem;color:#fbbf24;"><strong>Potential Impact:</strong> Exploiting ${escapeHtml(v.type)} (${escapeHtml(v.cwe_id)}) can compromise data confidentiality or system integrity.</p>
                <p class="muted" style="margin:4px 0;"><strong>Safer Alternative:</strong> ${escapeHtml(v.recommendation)}</p>
                ${rec ? `
                    <code>- ${escapeHtml(rec.original_code)}<br>+ ${escapeHtml(rec.recommended_code)}</code>
                    <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:4px;">
                        <button class="btn btn-sm btn-success" onclick="updateRecStatus(${rec.id}, 'accepted')">Accept</button>
                        <button class="btn btn-sm btn-secondary" onclick="updateRecStatus(${rec.id}, 'rejected')">Reject</button>
                        <button class="btn btn-sm btn-primary" onclick="getInlineAISuggestion(${v.id}, ${rec.id})">AI Deep-Dive</button>
                        <span id="rec-status-${rec.id}" class="muted">Status: ${escapeHtml(rec.status)}</span>
                    </div>
                    <div id="inline-ai-${v.id}" class="muted" style="margin-top:6px;"></div>
                ` : ''}
            </div>
        `;
    }).join('');
}

async function updateRecStatus(recId, status) {
    try {
        const res = await fetch(`${API_BASE}/recommendations/${recId}`, {
            method: 'PATCH',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ status }),
        });
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
            outEl.textContent = `Server returned HTTP ${res.status} (non-JSON). If Render is restarting, please wait a few seconds and try again.`;
            return showToast('Server is warming up or returned an unexpected response.', true);
        }
        const data = await res.json();
        if (data.success) {
            const el = document.getElementById(`rec-status-${recId}`);
            if (el) el.textContent = `Status: ${data.recommendation.status}`;
            showToast(`Recommendation ${status}.`);
        }
    } catch (err) {
        showToast('Failed to update recommendation.', true);
    }
}
window.updateRecStatus = updateRecStatus;

async function getInlineAISuggestion(findingId, recId) {
    const box = document.getElementById(`inline-ai-${findingId}`);
    if (box) box.textContent = 'Asking AI Assistant for explanation & suggestion...';
    try {
        const code = document.getElementById('code-input').value;
        const [expRes, fixRes] = await Promise.all([
            fetch(`${API_BASE}/ai/explain`, {
                method: 'POST',
                headers: authHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({ finding_id: findingId }),
            }),
            fetch(`${API_BASE}/ai/fix-suggestion`, {
                method: 'POST',
                headers: authHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({ finding_id: findingId, code }),
            }),
        ]);
        const expData = await expRes.json();
        const fixData = await fixRes.json();
        if (box) {
            const sug = fixData.suggestion || {};
            box.innerHTML = `
                <div style="background:rgba(0,245,255,0.07);border-left:3px solid #00f5ff;padding:8px;border-radius:6px;color:#e2e8f0;">
                    <strong>AI Suggestion (${escapeHtml(expData.source || 'assistant')}):</strong><br>
                    ${escapeHtml(sug.explanation || expData.explanation || '')}
                    ${sug.recommended_code ? `<code style="margin-top:4px;">${escapeHtml(sug.recommended_code)}</code>` : ''}
                </div>
            `;
        }
        showToast('AI suggestion generated.');
    } catch (err) {
        if (box) box.textContent = 'Failed to load AI suggestion.';
    }
}
window.getInlineAISuggestion = getInlineAISuggestion;

function renderFilteredFindings() {
    if (!currentScanData) return;
    const q = (document.getElementById('vuln-search').value || '').toLowerCase();
    const sev = document.getElementById('vuln-sev-filter').value;
    const list = currentScanData.vulnerabilities.filter(v => {
        const matchesSev = !sev || v.severity === sev;
        const matchesQ = !q || `${v.type} ${v.cwe_id} ${v.description} ${v.line}`.toLowerCase().includes(q);
        return matchesSev && matchesQ;
    });

    const container = document.getElementById('vulnerabilities-list');
    if (list.length === 0) {
        container.innerHTML = '<p class="empty-msg">No matching vulnerabilities.</p>';
        return;
    }
    container.innerHTML = list.map(v => `
        <div class="vulnerability-item ${v.severity.toLowerCase()}">
            <div class="vuln-header">
                <span class="vuln-type">[${escapeHtml(v.finding_id)}] ${escapeHtml(v.type)} (${escapeHtml(v.cwe_id)})</span>
                <span class="vuln-severity ${v.severity.toLowerCase()}">${escapeHtml(v.severity)} &bull; Risk ${v.risk_score}/10</span>
            </div>
            <div class="vuln-details">
                <strong>${escapeHtml(v.file_name)}:${v.line}:${v.column}</strong> &bull;
                Confidence: ${escapeHtml(v.confidence)} (${v.is_confirmed ? 'Confirmed' : 'Potential'}) &bull; ${escapeHtml(v.priority)}
                <p style="margin-top:4px;">${escapeHtml(v.description)}</p>
            </div>
            <div class="vuln-code">${escapeHtml(v.code_snippet)}</div>
            <div class="vuln-recommendation">
                <strong>Rationale:</strong> ${escapeHtml(v.classification_reason)}<br>
                <strong>Mitigation:</strong> ${escapeHtml(v.recommendation)}
            </div>
        </div>
    `).join('');
}

function renderKPICards(containerId, items) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = items.map(it => `
        <div class="kpi-card">
            <div class="kpi-top">
                <span class="kpi-label">${escapeHtml(it.label)}</span>
                <span class="kpi-val">${escapeHtml(it.value)}</span>
            </div>
            <div class="kpi-bar-bg">
                <div class="kpi-bar-fill" style="width:${Math.min(100, Math.max(4, it.pct || 0))}%;background:${it.color || '#2dd4bf'};"></div>
            </div>
        </div>
    `).join('');
}

let activeTaintFilter = 'ALL';

function renderTaintFlows(flows) {
    const filterBar = document.getElementById('taint-filter-pills');
    const el = document.getElementById('taint-flows-list');
    if (!flows || !flows.length) {
        renderKPICards('taint-kpi-row', [
            { label: 'Total Taint Flows', value: 0, pct: 0, color: '#3b82f6' },
            { label: 'Critical Flows', value: 0, pct: 0, color: '#f43f5e' },
            { label: 'Affected Functions', value: 0, pct: 0, color: '#f59e0b' },
        ]);
        if (filterBar) filterBar.innerHTML = '';
        el.innerHTML = '<p class="empty-msg">No untrusted data flows detected. Run "Compile &amp; Scan" in the Compiler IDE.</p>';
        return;
    }

    // Deduplicate repeated flows by (vuln_type, function_name, sink_name)
    const groupedMap = new Map();
    flows.forEach(f => {
        const isCritical = f.vuln_type.includes('Command') || f.vuln_type.includes('Dynamic') || f.vuln_type.includes('Deserialization');
        const sev = isCritical ? 'CRITICAL' : 'HIGH';
        const key = `${f.vuln_type}|${f.function_name}|${f.sink_name}`;
        if (!groupedMap.has(key)) {
            groupedMap.set(key, { ...f, _sev: sev, _count: 1 });
        } else {
            groupedMap.get(key)._count += 1;
        }
    });
    const enriched = Array.from(groupedMap.values());
    const critCount = enriched.filter(f => f._sev === 'CRITICAL').length;
    const fnCount = new Set(enriched.map(f => f.function_name)).size;

    renderKPICards('taint-kpi-row', [
        { label: 'Total Taint Flows', value: flows.length, pct: Math.min(100, flows.length * 15), color: '#3b82f6' },
        { label: 'Critical Flows', value: critCount, pct: flows.length ? (critCount / enriched.length) * 100 : 0, color: '#f43f5e' },
        { label: 'Affected Functions', value: fnCount, pct: Math.min(100, fnCount * 20), color: '#f59e0b' },
    ]);

    if (filterBar) {
        const filters = [
            { key: 'ALL', label: `All (${enriched.length})` },
            { key: 'CRITICAL', label: 'Critical' },
            { key: 'HIGH', label: 'High' },
            { key: 'SQL', label: 'SQLi' },
            { key: 'Command', label: 'Command' },
        ];
        filterBar.innerHTML = filters.map(flt => `
            <button class="taint-filter-btn ${activeTaintFilter === flt.key ? 'active' : ''}" onclick="setTaintFilter('${flt.key}')">${flt.label}</button>
        `).join('');
    }

    const visible = enriched.filter(f => {
        if (activeTaintFilter === 'ALL') return true;
        if (activeTaintFilter === 'CRITICAL' || activeTaintFilter === 'HIGH') return f._sev === activeTaintFilter;
        return f.vuln_type.includes(activeTaintFilter);
    });

    if (!visible.length) {
        el.innerHTML = '<p class="empty-msg">No flows match this filter.</p>';
        return;
    }

    const sourceLines = (document.getElementById('code-input')?.value || '').split('\n');

    el.innerHTML = visible.map((f, idx) => {
        const nodesHtml = (f.trace || []).map((h, nIdx) => {
            const cls = h.stage === 'SOURCE' ? 'tn-source' : (h.stage === 'SINK' ? 'tn-sink' : 'tn-var');
            const shortVal = (h.label || '').replace(/Variable\s+/g, '').slice(0, 22);
            const arrow = nIdx < f.trace.length - 1 ? '<span class="taint-glow-arrow">&rarr;</span>' : '';
            return `
                <div class="taint-node-pill ${cls}" onclick="toggleTaintSnippet('tsnip-${idx}', ${h.line})" title="Click to inspect line ${h.line}">
                    <div class="taint-eyebrow">${escapeHtml(h.stage)} &bull; L${h.line}</div>
                    <div class="taint-code-val">${escapeHtml(shortVal)}</div>
                </div>${arrow}
            `;
        }).join('');

        const defaultLine = sourceLines[f.sink_line - 1] || '';
        return `
            <div class="taint-flow-card">
                <div class="taint-flow-header">
                    <div>
                        <strong>${escapeHtml(f.vuln_type)}</strong>
                        ${f._count > 1 ? `<span class="count-badge">&times;${f._count}</span>` : ''}
                        <div class="muted" style="font-size:0.8rem;"><code>${escapeHtml(f.function_name)}()</code> &bull; ${escapeHtml(f.cwe_id)}</div>
                    </div>
                    <span class="vuln-severity ${f._sev.toLowerCase()}">${f._sev}</span>
                </div>
                <div class="taint-node-strip">${nodesHtml}</div>
                <p style="font-size:0.84rem;color:#e2e8f0;margin-bottom:4px;line-height:1.45;">
                    <strong>What happens here:</strong> ${describeTaintFlow(f)}
                </p>
                <div id="tsnip-${idx}" class="taint-snippet-drawer hidden">L${f.sink_line}: ${escapeHtml(defaultLine.trim())}</div>
            </div>
        `;
    }).join('');
}

function toggleTaintSnippet(drawerId, lineNo) {
    const drawer = document.getElementById(drawerId);
    if (!drawer) return;
    const lines = (document.getElementById('code-input')?.value || '').split('\n');
    const codeLine = lines[lineNo - 1] !== undefined ? lines[lineNo - 1].trim() : '(source unavailable)';
    drawer.textContent = `Line ${lineNo}: ${codeLine}`;
    drawer.classList.toggle('hidden');
}
window.toggleTaintSnippet = toggleTaintSnippet;

function setTaintFilter(key) {
    activeTaintFilter = key;
    if (currentScanData) renderTaintFlows(currentScanData.taint_flows || []);
}
window.setTaintFilter = setTaintFilter;

function describeTaintFlow(f) {
    const fn = escapeHtml(f.function_name || 'this function');
    const srcLine = f.source_line;
    const sinkLine = f.sink_line;
    const sink = escapeHtml(f.sink_name || 'a sensitive function');
    const vtype = f.vuln_type || '';
    if (vtype.includes('SQL')) {
        return `In <code>${fn}()</code>, untrusted input enters on Line ${srcLine} and flows directly into the SQL query at <code>${sink}()</code> on Line ${sinkLine}. An attacker can alter your database query; use parameterized <code>?</code> placeholders instead.`;
    }
    if (vtype.includes('Command')) {
        return `In <code>${fn}()</code>, unvalidated input from Line ${srcLine} is passed into system shell call <code>${sink}()</code> on Line ${sinkLine}. An attacker could run arbitrary OS commands; pass a list of arguments with <code>shell=False</code>.`;
    }
    if (vtype.includes('Dynamic Code')) {
        return `In <code>${fn}()</code>, user input from Line ${srcLine} is executed as live Python code by <code>${sink}()</code> on Line ${sinkLine}. This allows full code execution; use <code>ast.literal_eval()</code> or <code>json.loads()</code> instead.`;
    }
    if (vtype.includes('Deserialization')) {
        return `In <code>${fn}()</code>, untrusted data from Line ${srcLine} is loaded by unsafe deserializer <code>${sink}()</code> on Line ${sinkLine}, which can execute arbitrary objects. Switch to <code>json.loads()</code> or <code>yaml.safe_load()</code>.`;
    }
    if (vtype.includes('Path Traversal')) {
        return `In <code>${fn}()</code>, an unvalidated filename from Line ${srcLine} is used in <code>${sink}()</code> on Line ${sinkLine}. An attacker could use <code>../</code> to read or overwrite sensitive system files.`;
    }
    return `In <code>${fn}()</code>, untrusted input enters at Line ${srcLine} and reaches <code>${sink}()</code> at Line ${sinkLine} without sanitization. Validate or sanitize the input before using it.`;
}

function setTaintFilter(key) {
    activeTaintFilter = key;
    if (currentScanData) renderTaintFlows(currentScanData.taint_flows || []);
}
window.setTaintFilter = setTaintFilter;

function buildTaintSVGDiagram(trace) {
    if (!trace.length) return '';
    const nodeW = 112;
    const gap = 26;
    const totalW = trace.length * nodeW + (trace.length - 1) * gap + 20;
    const palette = {
        SOURCE: { fill: '#452b09', stroke: '#f59e0b', text: '#fcd34d', title: 'Source' },
        VARIABLE: { fill: '#102a4c', stroke: '#3b82f6', text: '#93c5fd', title: 'Variable' },
        TRANSFORMATION: { fill: '#2a1647', stroke: '#a855f7', text: '#d8b4fe', title: 'Transform' },
        SINK: { fill: '#4c1118', stroke: '#ef4444', text: '#fca5a5', title: 'Sink' },
    };

    const shapes = trace.map((h, i) => {
        const x = 10 + i * (nodeW + gap);
        const y = 14;
        const p = palette[h.stage] || palette.VARIABLE;
        const shortLbl = (h.label || '').replace(/Variable\s+/g, '').slice(0, 15);
        const arrow = i < trace.length - 1
            ? `<line x1="${x + nodeW}" y1="${y + 22}" x2="${x + nodeW + gap - 4}" y2="${y + 22}" stroke="#64748b" stroke-width="2" />
               <polygon points="${x + nodeW + gap - 4},${y + 17} ${x + nodeW + gap},${y + 22} ${x + nodeW + gap - 4},${y + 27}" fill="#64748b" />`
            : '';
        return `
            <rect x="${x}" y="${y}" width="${nodeW}" height="44" rx="10" fill="${p.fill}" stroke="${p.stroke}" stroke-width="1.6" />
            <text x="${x + nodeW / 2}" y="${y + 17}" fill="${p.text}" font-size="11" font-weight="bold" text-anchor="middle">${p.title} (L${h.line})</text>
            <text x="${x + nodeW / 2}" y="${y + 33}" fill="#e2e8f0" font-size="10" text-anchor="middle">${escapeHtml(shortLbl)}</text>
            ${arrow}
        `;
    }).join('');

    return `<svg width="${totalW}" height="72" viewBox="0 0 ${totalW} 72" xmlns="http://www.w3.org/2000/svg">${shapes}</svg>`;
}

function renderTokensTable(lex) {
    const stats = lex.stats || {};
    document.getElementById('token-stats-bar').innerHTML = Object.entries(stats)
        .map(([k, v]) => `<div class="mini-stat"><strong>${escapeHtml(k)}:</strong> ${v}</div>`).join('');

    const tbody = document.getElementById('tokens-table-body');
    const tokens = lex.tokens || [];
    tbody.innerHTML = tokens.map((t, i) => `
        <tr><td>${i + 1}</td><td>${escapeHtml(t.category)}</td><td>${escapeHtml(t.raw_type)}</td><td><code>${escapeHtml(t.value)}</code></td><td>${t.line}</td><td>${t.column}</td></tr>
    `).join('');
}

function renderSyntaxAndSemantic(syntax, sem) {
    const panel = document.getElementById('syntax-semantic-panel');
    const st = syntax.stats || {};
    const lexStats = currentScanData?.compiler?.lexical?.stats || {};
    const scopes = sem.scopes || [];

    renderKPICards('lexsyn-kpi-row', [
        { label: 'Lexical Tokens', value: lexStats.total_tokens ?? 0, pct: Math.min(100, (lexStats.total_tokens || 0) / 5), color: '#3b82f6' },
        { label: 'AST Nodes', value: st.total_nodes ?? 0, pct: Math.min(100, (st.total_nodes || 0) / 5), color: '#f59e0b' },
        { label: 'Semantic Scopes', value: scopes.length, pct: Math.min(100, scopes.length * 15), color: '#2dd4bf' },
    ]);

    const statusBanner = syntax.is_valid
        ? '<div class="syntax-status-banner syntax-ok"><span>STATUS: VALID PYTHON SYNTAX</span><span>&#10004;</span></div>'
        : '<div class="syntax-status-banner syntax-bad"><span>STATUS: SYNTAX ERROR DETECTED</span><span>&#10008;</span></div>';

    // Identify functions with taint/vulnerabilities for warning highlight
    const riskyFns = new Set((currentScanData?.taint_flows || []).map(f => f.function_name));

    const rootScopes = scopes.filter(s => !s.parent);
    const childScopes = scopes.filter(s => s.parent);

    const renderScopeRow = (s, indentPx = 0) => {
        const isRisky = riskyFns.has(s.name);
        const params = (s.parameters || []).length
            ? `<span class="scope-pill-param">Params: ${escapeHtml(s.parameters.join(', '))}</span>`
            : '';
        const locals = (s.locals || []).length
            ? `<span class="scope-pill-local">Locals: ${escapeHtml(s.locals.slice(0, 6).join(', '))}${s.locals.length > 6 ? '...' : ''}</span>`
            : '';
        return `
            <div class="scope-row ${isRisky ? 'scope-vuln-warn' : ''}" style="margin-left:${indentPx}px;">
                <strong>${isRisky ? '&#9888;' : '&#9881;'} ${escapeHtml(s.name)}</strong>
                <span class="muted">(${escapeHtml(s.type)}, L${s.line})</span>
                ${params} ${locals}
            </div>
        `;
    };

    const scopeTreeHtml = rootScopes.map(r => {
        const kids = childScopes.filter(c => c.parent === r.name).map(c => renderScopeRow(c, 18)).join('');
        return `
            <details open>
                <summary style="cursor:pointer;list-style:none;">${renderScopeRow(r, 0)}</summary>
                ${kids}
            </details>
        `;
    }).join('') || scopes.map(s => renderScopeRow(s, 0)).join('');

    panel.innerHTML = `
        <div class="card-panel">
            <h3>A. Syntax Analysis (<code>ast.parse</code>)</h3>
            ${statusBanner}
            ${(syntax.errors || []).map(e => `<p style="color:#f43f5e;margin-bottom:8px;">Line ${e.line}:${e.column} - ${escapeHtml(e.message)}</p>`).join('')}
            <div class="kpi-grid" style="margin-top:10px;margin-bottom:8px;">
                <div class="big-stat-box"><div class="muted">Functions</div><div class="big-stat-num">${st.functions ?? 0}</div></div>
                <div class="big-stat-box"><div class="muted">Total Nodes</div><div class="big-stat-num">${st.total_nodes ?? 0}</div></div>
                <div class="big-stat-box"><div class="muted">Max Depth</div><div class="big-stat-num">${st.max_depth ?? 0}</div></div>
            </div>
            <details class="raw-json-details">
                <summary>View Raw Syntax JSON</summary>
                <pre class="console-output" style="margin-top:8px;">${escapeHtml(JSON.stringify(st, null, 2))}</pre>
            </details>
        </div>
        <div class="card-panel">
            <h3>B. Collapsible Semantic Scope Tree (<code>symtable</code>)</h3>
            <div style="max-height:260px;overflow-y:auto;margin-top:10px;">
                ${scopeTreeHtml || '<p class="muted">No scopes extracted.</p>'}
            </div>
            <div class="mini-stats-bar" style="margin-top:10px;margin-bottom:0;">
                <div class="mini-stat">Undefined Vars: <strong>${(sem.undefined_variables || []).length}</strong></div>
                <div class="mini-stat">Type Warnings: <strong>${(sem.type_warnings || []).length}</strong></div>
                <div class="mini-stat">Call Bugs: <strong>${(sem.call_issues || []).length}</strong></div>
            </div>
        </div>
    `;

    renderScopeFlowMap(scopes);
}

async function renderScopeFlowMap(scopes) {
    const wrapper = document.getElementById('lexsyn-flow-panel');
    const box = document.getElementById('lexsyn-mermaid-box');
    if (!wrapper || !box || !window.mermaid || !scopes.length) {
        if (wrapper) wrapper.classList.add('hidden');
        return;
    }
    wrapper.classList.remove('hidden');

    const lines = ['flowchart LR'];
    scopes.slice(0, 12).forEach((s, idx) => {
        const id = `S${idx}`;
        const label = `${s.name} (L${s.line})`.replace(/"/g, "'");
        lines.push(`    ${id}["${label}"]`);
        if (s.parent) {
            const pIdx = scopes.findIndex(p => p.name === s.parent);
            if (pIdx >= 0) lines.push(`    S${pIdx} --> ${id}`);
        }
    });

    try {
        const { svg } = await mermaid.render('scope-svg-' + Date.now(), lines.join('\n'));
        box.innerHTML = svg;
    } catch (err) {
        box.textContent = 'Scope map unavailable.';
    }
}

function renderASTVisualization(astData) {
    const treeContainer = document.getElementById('ast-tree-container');
    if (!astData || !astData.tree) {
        treeContainer.innerHTML = '<p class="empty-msg">AST unavailable (check syntax errors).</p>';
    } else {
        const renderNode = (node) => {
            const kids = (node.children || []).map(renderNode).join('');
            return `
                <div class="ast-node">
                    <div class="ast-label">${escapeHtml(node.label)} ${node.line ? `<span class="muted">(L${node.line})</span>` : ''}</div>
                    ${kids}
                </div>
            `;
        };
        treeContainer.innerHTML = renderNode(astData.tree);
    }

    document.getElementById('ast-meta-container').innerHTML = `
        <p><strong>Functions:</strong> ${(astData.functions || []).map(f => escapeHtml(f.name)).join(', ') || 'None'}</p>
        <p><strong>Classes:</strong> ${(astData.classes || []).map(c => escapeHtml(c.name)).join(', ') || 'None'}</p>
        <p><strong>Imports:</strong> ${(astData.imports || []).map(i => escapeHtml(i.module)).join(', ') || 'None'}</p>
        <p><strong>Security-Sensitive Calls:</strong> ${(astData.security_sensitive_ops || []).map(o => `${escapeHtml(o.callee)} (L${o.line})`).join(', ') || 'None'}</p>
    `;
}

function populateAISelect(vulns) {
    const sel = document.getElementById('ai-finding-select');
    sel.innerHTML = vulns.map(v => `<option value="${v.id}">${escapeHtml(v.finding_id)} - ${escapeHtml(v.type)} (Line ${v.line})</option>`).join('');
}

async function askAIAssistant() {
    const findingId = document.getElementById('ai-finding-select').value;
    if (!findingId) return showToast('Select a finding first.', true);
    const question = document.getElementById('ai-question-input').value;
    const box = document.getElementById('ai-response-box');
    box.textContent = 'Generating explanation...';

    const res = await fetch(`${API_BASE}/ai/explain`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ finding_id: Number(findingId), question }),
    });
    const data = await res.json();
    box.textContent = data.success ? `${data.explanation}\n\n[${data.source}] ${data.advisory}` : (data.error || 'AI error');
}

// Dashboard & Reports
function bindDashboardControls() {
    document.getElementById('dash-refresh-btn').addEventListener('click', loadDashboard);
}

async function loadDashboard() {
    const sev = document.getElementById('dash-sev-filter')?.value || '';
    const file = document.getElementById('dash-file-filter')?.value || '';
    const params = new URLSearchParams();
    if (sev) params.set('severity', sev);
    if (file) params.set('file', file);

    try {
        const res = await fetch(`${API_BASE}/dashboard?${params.toString()}`, { headers: authHeaders() });
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
            outEl.textContent = `Server returned HTTP ${res.status} (non-JSON). If Render is restarting, please wait a few seconds and try again.`;
            return showToast('Server is warming up or returned an unexpected response.', true);
        }
        const data = await res.json();
        if (!data.success) return;
        const d = data.dashboard;
        document.getElementById('dash-total-scans').textContent = d.total_scans;
        document.getElementById('dash-avg-score').textContent = d.avg_security_score;
        document.getElementById('dash-total-vulns').textContent = d.total_vulnerabilities;
        document.getElementById('dash-crit-high').textContent = `${d.severity_distribution.critical || 0} / ${d.severity_distribution.high || 0}`;

        renderDashboardCharts(d);

        document.getElementById('hotspots-list').innerHTML = (d.most_vulnerable_files || []).length
            ? d.most_vulnerable_files.map(h => `<div class="mini-stat" style="margin-bottom:6px;">${escapeHtml(h.file_name)} — <strong>${h.count}</strong> findings</div>`).join('')
            : '<p class="empty-msg">No file hotspots yet.</p>';

        document.getElementById('recent-scans-list').innerHTML = (d.recent_scans || []).length
            ? d.recent_scans.slice(0, 5).map(s => `<div class="mini-stat" style="margin-bottom:6px;">#${s.id} ${escapeHtml(s.file_name)} — Score ${s.security_score} (${s.total_vulnerabilities} vulns)</div>`).join('')
            : '<p class="empty-msg">No scans recorded yet.</p>';
    } catch (e) {
        console.error(e);
    }
}

function renderDashboardCharts(d) {
    if (!window.Chart) return;
    const sevCtx = document.getElementById('severityChartCanvas');
    if (severityChartInstance) severityChartInstance.destroy();
    severityChartInstance = new Chart(sevCtx, {
        type: 'bar',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
            datasets: [{
                label: 'Findings',
                data: ['critical', 'high', 'medium', 'low', 'info'].map(k => d.severity_distribution[k] || 0),
                backgroundColor: ['#ef4444', '#f59e0b', '#eab308', '#10b981', '#6b7280'],
            }],
        },
        options: { plugins: { legend: { display: false } } },
    });

    const trCtx = document.getElementById('trendChartCanvas');
    if (trendChartInstance) trendChartInstance.destroy();
    trendChartInstance = new Chart(trCtx, {
        type: 'line',
        data: {
            labels: (d.trends || []).map(t => `#${t.scan_id}`),
            datasets: [{
                label: 'Security Score',
                data: (d.trends || []).map(t => t.security_score),
                borderColor: '#00f5ff',
                tension: 0.3,
            }],
        },
    });
}

async function loadReports() {
    const res = await fetch(`${API_BASE}/history`, { headers: authHeaders() });
    const data = await res.json();
    const scans = data.scans || [];

    document.getElementById('all-reports-list').innerHTML = scans.length
        ? scans.map(s => `
            <div class="card-panel">
                <h4>Scan #${s.id} &bull; ${escapeHtml(s.file_name)}</h4>
                <p class="muted">Score: ${s.security_score}/100 (${escapeHtml(s.risk_level)}) &bull; ${s.total_vulnerabilities} findings</p>
                <div class="button-group" style="margin-top:10px;">
                    <a class="btn btn-sm btn-primary" href="${API_BASE}/reports/${s.id}?format=pdf&download=true" target="_blank">PDF Report</a>
                    <a class="btn btn-sm btn-secondary" href="${API_BASE}/reports/${s.id}?format=json&download=true" target="_blank">JSON Report</a>
                </div>
            </div>
        `).join('')
        : '<p class="empty-msg">No reports generated yet. Run a scan in the Compiler IDE.</p>';
}

async function loadHealthStatus() {
    const res = await fetch(`${API_BASE}/health`);
    const data = await res.json();
    document.getElementById('health-status-pre').textContent = JSON.stringify(data, null, 2);
}
