document.addEventListener('DOMContentLoaded', () => {
    const scanForm       = document.getElementById('scan-form');
    const urlInput       = document.getElementById('target-url');
    const permCheck      = document.getElementById('permission-check');
    const scanBtn        = document.getElementById('scan-btn');
    const panelStatus    = document.getElementById('panel-status');
    const scannerSection = document.getElementById('scanner-section');
    const loadingState   = document.getElementById('loading-state');
    const loadingTitle   = document.getElementById('loading-title');
    const loadingText    = document.getElementById('loading-text');
    const stepFill       = document.getElementById('step-fill');
    const resultsSection = document.getElementById('results-section');
    const newScanBtn     = document.getElementById('new-scan-btn');

    // ── Checkbox enables scan button ──────────────────────────────────────────
    permCheck.addEventListener('change', () => {
        scanBtn.disabled = !permCheck.checked;
    });

    // ── New Scan button resets UI ─────────────────────────────────────────────
    newScanBtn.addEventListener('click', () => {
        resultsSection.classList.add('hidden');
        scannerSection.classList.remove('hidden');
        urlInput.value = '';
        permCheck.checked = false;
        scanBtn.disabled = true;
        panelStatus.textContent = 'Idle';
        panelStatus.className = 'panel-status idle';
        window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // ── Form Submit ───────────────────────────────────────────────────────────
    scanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!permCheck.checked) return;

        const targetUrl = urlInput.value.trim();
        if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
            showError('URL must start with http:// or https://');
            return;
        }

        // Transition to loading
        scannerSection.classList.add('hidden');
        resultsSection.classList.add('hidden');
        loadingState.classList.remove('hidden');
        panelStatus.textContent = 'Scanning';
        panelStatus.className = 'panel-status scanning';

        // Animated loading steps
        const phases = [
            { text: 'Validating URL format...', pct: 10 },
            { text: 'Fetching target page...', pct: 25 },
            { text: 'Testing query parameters...', pct: 45 },
            { text: 'Analyzing HTTP security headers...', pct: 65 },
            { text: 'Inspecting form endpoints...', pct: 82 },
            { text: 'Generating security report...', pct: 96 }
        ];

        let phaseIdx = 0;
        const phaseTimer = setInterval(() => {
            if (phaseIdx < phases.length) {
                loadingText.textContent = phases[phaseIdx].text;
                stepFill.style.width = phases[phaseIdx].pct + '%';
                phaseIdx++;
            }
        }, 900);

        try {
            const res = await fetch('/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: targetUrl, permission_granted: true })
            });

            clearInterval(phaseTimer);
            stepFill.style.width = '100%';
            const data = await res.json();

            if (!res.ok || data.error) throw new Error(data.error || 'Scan failed');

            // Short pause then show results
            await delay(400);
            loadingState.classList.add('hidden');
            renderResults(data, targetUrl);
            resultsSection.classList.remove('hidden');
            resultsSection.classList.add('fade-in');
            panelStatus.textContent = 'Done';
            panelStatus.className = 'panel-status idle';
            window.scrollTo({ top: 0, behavior: 'smooth' });

        } catch (err) {
            clearInterval(phaseTimer);
            loadingState.classList.add('hidden');
            scannerSection.classList.remove('hidden');
            panelStatus.textContent = 'Idle';
            panelStatus.className = 'panel-status idle';
            showError('Scan Error: ' + err.message);
        }
    });

    // ── Render All Results ────────────────────────────────────────────────────
    function renderResults(data, targetUrl) {
        document.getElementById('results-target-url').textContent = targetUrl;
        renderScore(data.risk_score, data);
        renderSQLi(data.sql_injection);
        renderXSS(data.xss_reflection);
        renderHeaders(data.security_headers);
        renderForms(data.forms_analysis, targetUrl);
    }

    // Score Banner
    function renderScore(rs, data) {
        const score = rs.score;
        const num   = document.getElementById('score-num');
        const label = document.getElementById('score-risk-label');
        const summary = document.getElementById('score-summary-text');
        const ring  = document.getElementById('ring-fill');
        const banner = document.getElementById('score-banner');

        num.textContent   = score;
        label.textContent = rs.label;
        summary.textContent = rs.summary;

        // Ring circumference = 2π×50 ≈ 314
        const offset = 314 - (314 * score / 100);
        ring.style.strokeDashoffset = offset;

        const color = score <= 30 ? 'var(--danger)' : score <= 60 ? 'var(--warn)' : score <= 80 ? 'var(--blue)' : 'var(--green)';
        ring.style.stroke = color;
        num.style.color   = color;
        label.style.color = color;

        // Score breakdown items
        const sqliStatus  = data.sql_injection.status;
        const xssStatus   = data.xss_reflection.status;
        const missingHdrs = data.security_headers.missing_headers.length;
        const formNotes   = data.forms_analysis.security_notes.length;

        const breakdown = document.getElementById('score-breakdown');
        breakdown.innerHTML = `
            ${breakdownItem('SQL Injection', sqliStatus === 'Possible Risk' ? 'Possible Risk' : sqliStatus === 'No parameters to test' ? 'No Params' : 'Clean', sqliStatus === 'Possible Risk' ? 'val-risk' : 'val-safe')}
            ${breakdownItem('XSS Reflection', xssStatus === 'Possible Risk' ? 'Possible Risk' : xssStatus === 'No parameters to test' ? 'No Params' : 'Clean', xssStatus === 'Possible Risk' ? 'val-risk' : 'val-safe')}
            ${breakdownItem('Missing Headers', missingHdrs + ' / 6', missingHdrs >= 4 ? 'val-risk' : missingHdrs >= 2 ? 'val-warn' : 'val-safe')}
            ${breakdownItem('Form Issues', formNotes > 0 ? formNotes + ' Found' : 'None', formNotes > 0 ? 'val-warn' : 'val-safe')}
        `;
    }

    function breakdownItem(label, val, cls) {
        return `<div class="breakdown-item"><div class="breakdown-label">${label}</div><div class="breakdown-val ${cls}">${val}</div></div>`;
    }

    // SQL Injection
    function renderSQLi(sqli) {
        const badge    = document.getElementById('sqli-badge');
        const params   = document.getElementById('sqli-params');
        const findings = document.getElementById('sqli-findings');
        const rec      = document.getElementById('sqli-rec-text');

        const isRisk   = sqli.status === 'Possible Risk';
        const noParams = sqli.status === 'No parameters to test';

        badge.textContent = sqli.status;
        badge.className   = 'card-status-badge ' + (isRisk ? 'badge-risk' : noParams ? 'badge-warn' : 'badge-safe');

        params.textContent = sqli.tested_params.length ? sqli.tested_params.join(', ') : 'None';

        findings.innerHTML = '';
        if (sqli.findings && sqli.findings.length) {
            sqli.findings.forEach(f => {
                const li = document.createElement('li');
                li.textContent = f;
                findings.appendChild(li);
            });
            findings.className = 'findings-list danger';
        } else {
            findings.innerHTML = '<li>No SQL error indicators detected.</li>';
            findings.className = 'findings-list';
        }

        rec.textContent = sqli.recommendations;
    }

    // XSS Reflection
    function renderXSS(xss) {
        const badge    = document.getElementById('xss-badge');
        const params   = document.getElementById('xss-params');
        const findings = document.getElementById('xss-findings');
        const rec      = document.getElementById('xss-rec-text');

        const isRisk   = xss.status === 'Possible Risk';
        const noParams = xss.status === 'No parameters to test';

        badge.textContent = xss.status;
        badge.className   = 'card-status-badge ' + (isRisk ? 'badge-risk' : noParams ? 'badge-warn' : 'badge-safe');

        params.textContent = xss.tested_params.length ? xss.tested_params.join(', ') : 'None';

        findings.innerHTML = '';
        if (xss.reflections_found && xss.reflections_found.length) {
            xss.reflections_found.forEach(f => {
                const li = document.createElement('li');
                li.textContent = f;
                findings.appendChild(li);
            });
            findings.className = 'findings-list danger';
        } else {
            findings.innerHTML = '<li>No input reflections detected in response.</li>';
            findings.className = 'findings-list';
        }

        rec.textContent = xss.recommendations;
    }

    // Security Headers
    function renderHeaders(headers) {
        const grid = document.getElementById('headers-grid');
        grid.innerHTML = '';

        const allHeaders = {
            'content-security-policy':   'Reduces XSS attack surface.',
            'x-frame-options':           'Prevents clickjacking attacks.',
            'x-content-type-options':    'Stops MIME-type sniffing.',
            'strict-transport-security': 'Enforces HTTPS connections.',
            'referrer-policy':           'Controls referrer information.',
            'permissions-policy':        'Restricts browser feature access.'
        };

        const presentSet = new Set(headers.present_headers.map(h => h.toLowerCase()));

        Object.entries(allHeaders).forEach(([name, reason]) => {
            const present = presentSet.has(name);
            const item = document.createElement('div');
            item.className = 'header-item';
            item.innerHTML = `
                <div class="header-dot ${present ? 'present' : 'missing'}"></div>
                <div>
                    <div class="header-name">${name}</div>
                    <div class="header-reason">${present ? '✓ Present' : reason}</div>
                </div>
            `;
            grid.appendChild(item);
        });
    }

    // Forms
    function renderForms(forms, baseUrl) {
        const grid        = document.getElementById('forms-grid');
        const countBadge  = document.getElementById('forms-count-badge');
        const notesSection = document.getElementById('forms-notes-section');
        const notesList   = document.getElementById('forms-notes-list');

        countBadge.textContent = `${forms.forms_found} form${forms.forms_found !== 1 ? 's' : ''}`;
        grid.innerHTML = '';

        if (forms.forms_found === 0) {
            grid.innerHTML = '<p style="color:var(--text-muted);font-size:0.85rem;">No HTML forms detected on this page.</p>';
        } else {
            forms.form_details.forEach(form => {
                const inputSummary = form.inputs.slice(0, 3).map(i => i.type).join(', ') + (form.inputs.length > 3 ? '...' : '');
                const methodCls = form.method === 'POST' ? 'method-post' : 'method-get';
                const el = document.createElement('div');
                el.className = 'form-item';
                el.innerHTML = `
                    <div class="form-item-header">
                        <span class="form-item-title">${form.id}</span>
                        <span class="form-method ${methodCls}">${form.method}</span>
                    </div>
                    <div class="form-detail-row"><span>Action</span><span class="form-detail-val">${form.action}</span></div>
                    <div class="form-detail-row"><span>Fields</span><span class="form-detail-val">${form.inputs.length}</span></div>
                    <div class="form-detail-row"><span>Types</span><span class="form-detail-val">${inputSummary || 'None'}</span></div>
                    <div class="form-detail-row"><span>Password field</span><span class="form-detail-val" style="color:${form.has_password ? 'var(--warn)' : 'var(--green)'}">${form.has_password ? 'Yes' : 'No'}</span></div>
                `;
                grid.appendChild(el);
            });
        }

        notesList.innerHTML = '';
        if (forms.security_notes && forms.security_notes.length) {
            notesSection.classList.remove('hidden');
            forms.security_notes.forEach(note => {
                const li = document.createElement('li');
                li.textContent = note;
                notesList.appendChild(li);
            });
        } else {
            notesSection.classList.add('hidden');
        }
    }

    // ── Utilities ─────────────────────────────────────────────────────────────
    function showError(msg) {
        const el = document.createElement('div');
        el.style.cssText = 'position:fixed;top:80px;right:24px;background:#1e1e2e;border:1px solid var(--danger);color:var(--danger);padding:14px 20px;border-radius:10px;font-size:0.88rem;z-index:9999;max-width:360px;box-shadow:0 8px 24px rgba(0,0,0,0.4);';
        el.textContent = msg;
        document.body.appendChild(el);
        setTimeout(() => el.remove(), 5000);
    }

    function delay(ms) {
        return new Promise(r => setTimeout(r, ms));
    }
});
