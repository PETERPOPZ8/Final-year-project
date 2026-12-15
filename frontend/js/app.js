window.__csrfToken = null;

function el(id) {
  return document.getElementById(id);
}

function readJSON(store, key, fallback) {
  try {
    const v = store.getItem(key);
    return v ? JSON.parse(v) : fallback;
  } catch (e) {
    return fallback;
  }
}

function showMessage(id, msg, kind = 'notice') {
  const n = el(id);
  if (n) {
    n.className = kind;
    n.textContent = msg;
    n.style.display = msg ? 'block' : 'none';
  }
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));
}

function applyTheme() {
  document.body.classList.toggle('dark', localStorage.getItem('scamshield_lightTheme') === 'false');
}

async function ensureCsrfToken() {
  if (window.__csrfToken) return window.__csrfToken;
  const res = await fetch('/api/csrf-token', { credentials: 'same-origin' });
  const data = await res.json().catch(() => ({}));
  if (data.csrf_token) {
    window.__csrfToken = data.csrf_token;
  }
  return window.__csrfToken;
}

async function apiFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
  if (method !== 'GET' && method !== 'HEAD') {
    const token = await ensureCsrfToken();
    if (token) headers['X-CSRF-Token'] = token;
  }

  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    method,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (data && data.csrf_token) {
    window.__csrfToken = data.csrf_token;
  }
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

async function requireLogin() {
  try {
    const data = await apiFetch('/api/auth/me');
    return data.user;
  } catch (err) {
    location.replace('/login.html');
    return null;
  }
}

async function logoutUser(event) {
  if (event) event.preventDefault();
  try {
    await apiFetch('/api/logout', { method: 'POST', body: '{}' });
  } catch (e) {
    // Ignore network error on logout and redirect
  }
  sessionStorage.removeItem('scamshieldLatestResult');
  localStorage.removeItem('scamshieldDemoLoggedIn');
  location.href = '/login.html';
}

function wireLogoutLinks() {
  document.querySelectorAll('a[href$="login.html"]').forEach((link) => {
    if (link.textContent.toLowerCase().includes('logout')) {
      link.removeAttribute('onclick');
      link.addEventListener('click', logoutUser);
    }
  });
}

function togglePasswordVisibility(inputId, btn) {
  const input = el(inputId);
  if (!input) return;
  const showing = input.type === 'text';
  input.type = showing ? 'password' : 'text';
  if (btn) btn.textContent = showing ? 'Show' : 'Hide';
}

function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function predictionClass(prediction) {
  if (prediction === 'Safe/Legitimate') return 'safe';
  if (prediction === 'Scam/Phishing') return 'danger-text';
  return 'warn';
}

function scanTypeLabel(scanType) {
  if (scanType === 'url') return 'URL Scam Detection';
  if (scanType === 'message') return 'Message Scam Detection';
  if (scanType === 'email') return 'Email Phishing Detection';
  if (scanType === 'file') return 'File Safety Check';
  return String(scanType || 'Scan');
}

function scannerPageForType(scanType) {
  if (scanType === 'url') return '/url-scanner.html';
  if (scanType === 'message') return '/message-scanner.html';
  if (scanType === 'email') return '/email-scanner.html';
  if (scanType === 'file') return '/file-scanner.html';
  return '/dashboard.html';
}

function openScanResult(scan) {
  try {
    sessionStorage.setItem('scamshieldLatestResult', JSON.stringify(scan));
  } catch (e) {}
  const idPart = scan && scan.id ? `?id=${encodeURIComponent(scan.id)}` : '';
  location.href = `/detection-result.html${idPart}`;
}

async function openResult() {
  const user = await requireLogin();
  if (!user) return;

  const params = new URLSearchParams(location.search);
  const scanId = params.get('id');
  let r = null;

  if (scanId) {
    try {
      const data = await apiFetch(`/api/history/${encodeURIComponent(scanId)}`);
      r = data.scan;
    } catch (err) {
      showMessage('resultError', err.message, 'notice');
    }
  }
  if (!r) {
    r = readJSON(sessionStorage, 'scamshieldLatestResult', null);
  }
  if (!r) {
    el('resultStatus').textContent = 'No scan result yet';
    el('resultRecommendation').textContent = 'Run a scan from the dashboard to see a report here.';
    return;
  }

  window.__currentScanId = r.id || null;
  const cls = predictionClass(r.prediction);
  el('resultType').textContent = scanTypeLabel(r.scan_type);
  el('resultStatus').textContent = r.prediction || 'Scan report';
  el('resultStatus').className = cls;

  el('resultScore').textContent = `${Number(r.confidence_score ?? 0).toFixed(1)}%`;
  el('resultScore').className = `risk ${cls}`;

  if (el('resultRiskLevel')) {
    el('resultRiskLevel').textContent = `Risk Level: ${r.risk_level || 'Unknown'}`;
    el('resultRiskLevel').className = cls;
  }

  el('resultItem').textContent = r.input_content || r.item || '';
  el('resultDate').textContent = `Scanned at: ${formatDateTime(r.scanned_at || r.date)}`;

  const indicators = r.indicators || r.findings || [];
  const listEl = el('resultFindings');
  listEl.textContent = '';
  if (indicators.length) {
    indicators.forEach((x) => {
      const li = document.createElement('li');
      li.textContent = String(x);
      listEl.appendChild(li);
    });
  } else {
    const li = document.createElement('li');
    li.textContent = 'No specific indicators returned.';
    listEl.appendChild(li);
  }

  el('resultRecommendation').textContent =
    r.explanation || r.recommendation || 'Verify independently before taking action.';

  const scanAgainBtn = el('scanAgainBtn');
  if (scanAgainBtn) {
    scanAgainBtn.href = scannerPageForType(r.scan_type);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  applyTheme();
  wireLogoutLinks();
});
