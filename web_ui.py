#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZeroDayAgent — 100% Offline, Zero-Dependency Local Web UI (Stdlib Only).

Uses Python's built-in http.server.ThreadingHTTPServer (no Flask/FastAPI/Streamlit).
Binds strictly to 127.0.0.1 and enforces air-gapped environment locks.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


OFFLINE_ENV_LOCKS = {
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
    "HF_DATASETS_OFFLINE": "1",
    "OLLAMA_NO_CLOUD": "1",
    "NO_PROXY": "127.0.0.1,localhost",
    "no_proxy": "127.0.0.1,localhost",
}
for _k, _v in OFFLINE_ENV_LOCKS.items():
    os.environ[_k] = _v

PROJECT_ROOT = Path(__file__).resolve().parent
SCAN_LOCK = threading.Lock()

EXT_BY_LANG = {
    "c": ".c",
    "cpp": ".cpp",
    "python": ".py",
    "java": ".java",
    "php": ".php",
    "js": ".js",
}

SAMPLE_C_CODE = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *ADMIN_SECRET = "AdminPass2026!Hardcoded";

void copy_username(const char *user_input) {
    char buf[32];
    strcpy(buf, user_input);
    printf("Welcome: %s\\n", buf);
}

void check_host(const char *host) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -n 1 %s", host);
    system(cmd);
}

int authenticate(const char *password) {
    if (strcmp(password, ADMIN_SECRET) == 0) {
        return 1;
    }
    return 0;
}
"""

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ZeroDayAgent — Local Agentic Vulnerability Scanner</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #121933;
    --panel-2: #182142;
    --border: #26325f;
    --text: #e6ecff;
    --muted: #93a3cc;
    --accent: #4f8cff;
    --accent-2: #22d3ee;
    --critical: #ef4444;
    --high: #f97316;
    --medium: #eab308;
    --low: #38bdf8;
    --ok: #22c55e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: radial-gradient(circle at top right, #16224a 0%, var(--bg) 55%);
    color: var(--text);
    min-height: 100vh;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 28px;
    background: rgba(18, 25, 51, 0.92);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 20;
    backdrop-filter: blur(8px);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 38px; height: 38px; border-radius: 10px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid; place-items: center; font-weight: 800; color: #071022; font-size: 18px;
  }
  .brand h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
  .brand span { font-size: 12px; color: var(--muted); }
  .status-pills { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .pill {
    font-size: 12px; padding: 5px 10px; border-radius: 999px;
    background: var(--panel-2); border: 1px solid var(--border); color: var(--muted);
  }
  .pill.ok { border-color: rgba(34,197,94,.45); color: #86efac; }
  .pill.warn { border-color: rgba(234,179,8,.45); color: #fde047; }

  .container { max-width: 1320px; margin: 0 auto; padding: 22px 24px 48px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 18px; }
  .tab-btn {
    background: var(--panel); color: var(--muted); border: 1px solid var(--border);
    padding: 10px 18px; border-radius: 10px; cursor: pointer; font-weight: 600; font-size: 14px;
    transition: all .15s;
  }
  .tab-btn.active {
    background: linear-gradient(135deg, rgba(79,140,255,.22), rgba(34,211,238,.15));
    color: var(--text); border-color: var(--accent);
  }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  .grid { display: grid; grid-template-columns: 1.05fr 1fr; gap: 20px; align-items: start; }
  @media (max-width: 980px) { .grid { grid-template-columns: 1fr; } }

  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 18px; box-shadow: 0 10px 30px rgba(0,0,0,.25);
  }
  .card h2 { margin: 0 0 12px; font-size: 16px; display: flex; align-items: center; justify-content: space-between; }

  .dropzone {
    border: 2px dashed var(--border); border-radius: 12px; padding: 18px;
    text-align: center; cursor: pointer; background: rgba(24, 33, 66, 0.55);
    transition: border-color .15s, background .15s; margin-bottom: 14px;
  }
  .dropzone.dragover { border-color: var(--accent-2); background: rgba(34, 211, 238, 0.08); }
  .dropzone p { margin: 4px 0; font-size: 13px; color: var(--muted); }
  .dropzone strong { color: var(--text); }

  .row { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; align-items: center; }
  label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); flex: 1; min-width: 130px; }
  input[type="text"], select, textarea {
    background: #0c1228; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 11px; font-size: 13px; outline: none;
  }
  input[type="text"]:focus, select:focus, textarea:focus { border-color: var(--accent); }
  textarea.code-editor {
    width: 100%; min-height: 290px; resize: vertical;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px; line-height: 1.5; tab-size: 4;
  }

  .checks { display: flex; flex-wrap: wrap; gap: 14px; margin: 12px 0; font-size: 13px; color: var(--muted); }
  .checks label { display: flex; align-items: center; gap: 6px; cursor: pointer; }

  .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
  button.primary {
    background: linear-gradient(135deg, var(--accent), #2563eb); color: #fff;
    border: none; border-radius: 9px; padding: 11px 18px; font-weight: 700; font-size: 14px;
    cursor: pointer; flex: 1; min-width: 160px;
  }
  button.primary:disabled { opacity: .55; cursor: not-allowed; }
  button.secondary {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 9px; padding: 10px 14px; font-weight: 600; font-size: 13px; cursor: pointer;
  }
  button.secondary:hover { border-color: var(--accent); }

  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
  .kpi {
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 10px 12px; text-align: center;
  }
  .kpi .num { font-size: 22px; font-weight: 800; }
  .kpi .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }

  .banner {
    padding: 12px 14px; border-radius: 10px; font-size: 13px; margin-bottom: 14px;
    background: rgba(79,140,255,.12); border: 1px solid rgba(79,140,255,.35);
    display: none; align-items: center; justify-content: space-between; gap: 10px;
  }
  .banner.show { display: flex; }
  .banner.error { background: rgba(239,68,68,.12); border-color: rgba(239,68,68,.45); color: #fca5a5; }
  .spinner {
    width: 16px; height: 16px; border: 2px solid rgba(255,255,255,.25);
    border-top-color: var(--accent-2); border-radius: 50%; animation: spin .8s linear infinite;
    display: inline-block; vertical-align: middle; margin-right: 8px;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  .finding {
    background: #0e1530; border: 1px solid var(--border); border-radius: 11px;
    padding: 14px; margin-bottom: 12px; border-left: 4px solid var(--high);
  }
  .finding.critical { border-left-color: var(--critical); }
  .finding.high { border-left-color: var(--high); }
  .finding.medium { border-left-color: var(--medium); }
  .finding.low { border-left-color: var(--low); }

  .finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; }
  .badge {
    font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 6px; text-transform: uppercase;
  }
  .badge.critical { background: rgba(239,68,68,.2); color: #fca5a5; }
  .badge.high { background: rgba(249,115,22,.2); color: #fdba74; }
  .badge.medium { background: rgba(234,179,8,.2); color: #fde047; }
  .badge.low { background: rgba(56,189,248,.2); color: #7dd3fc; }
  .badge.cwe { background: rgba(79,140,255,.2); color: #93c5fd; }
  .badge.ver { background: rgba(34,197,94,.16); color: #86efac; }

  .meta-line { font-size: 12px; color: var(--muted); margin-left: auto; }
  .finding p { margin: 6px 0; font-size: 13px; line-height: 1.48; color: #d5def7; }
  .finding pre {
    margin: 6px 0 8px; padding: 9px 11px; border-radius: 8px;
    background: #070b18; border: 1px solid #1f2a52; overflow-x: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #a5f3fc;
  }
  .sec-label { font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--muted); margin-top: 8px; }
  .empty { text-align: center; padding: 40px 16px; color: var(--muted); font-size: 14px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">Z</div>
    <div>
      <h1>ZeroDayAgent Web UI</h1>
      <span>Team 3 &bull; 100% Offline Air-Gapped Agentic Vulnerability Scanner (Python Stdlib)</span>
    </div>
  </div>
  <div class="status-pills" id="statusPills">
    <span class="pill">Checking local Ollama...</span>
  </div>
</header>

<div class="container">
  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('scanner', this)">Vulnerability Scanner</button>
    <button class="tab-btn" onclick="switchTab('rag', this)">Hybrid RAG Explorer</button>
  </div>

  <!-- TAB 1: SCANNER -->
  <div id="tab-scanner" class="tab-panel active">
    <div class="grid">
      <div class="card">
        <h2>
          <span>Source Code Input</span>
          <button class="secondary" type="button" onclick="loadSample()">Load Demo C Code</button>
        </h2>

        <div class="dropzone" id="dropzone" onclick="document.getElementById('fileInput').click()">
          <input type="file" id="fileInput" style="display:none" accept=".c,.h,.cpp,.cc,.cxx,.hpp,.py,.java,.php,.js,.ts,.txt" />
          <strong>Drop a source file here or click to upload</strong>
          <p>Supported: C, C++, Python, Java, PHP, JS &bull; Auto-runs immediately if enabled below</p>
        </div>

        <div class="row">
          <label class="field">
            Filename
            <input type="text" id="filename" value="snippet.c" placeholder="example.c" />
          </label>
          <label class="field">
            Language
            <select id="lang">
              <option value="auto">Auto-detect</option>
              <option value="c">C</option>
              <option value="cpp">C++</option>
              <option value="python">Python</option>
              <option value="java">Java</option>
              <option value="php">PHP</option>
              <option value="js">JavaScript</option>
            </select>
          </label>
          <label class="field">
            Scan Mode
            <select id="mode">
              <option value="fast" selected>Fast (Recommended for UI Demo)</option>
              <option value="group">Group (3-Group Balanced)</option>
              <option value="deep">Deep (3-Group + Full Tools)</option>
              <option value="auto">Auto (Speed Calibrated)</option>
            </select>
          </label>
        </div>

        <label class="field" style="width:100%">
          Paste or Edit Code
          <textarea id="codeEditor" class="code-editor" placeholder="Paste code here or upload a file above..."></textarea>
        </label>

        <div class="checks">
          <label><input type="checkbox" id="autoScanUpload" checked /> Auto-scan immediately on file upload</label>
          <label><input type="checkbox" id="useRag" checked /> Enable Hybrid RAG</label>
          <label><input type="checkbox" id="useVerify" /> Enable Verifier Judge</label>
          <label><input type="checkbox" id="useTools" /> Enable Agent Tools</label>
        </div>

        <div class="actions">
          <button class="primary" id="scanBtn" onclick="runScan()">Run Security Scan</button>
          <button class="secondary" type="button" onclick="clearInput()">Clear</button>
        </div>
      </div>

      <div class="card">
        <h2>
          <span>Scan Results</span>
          <span style="display:flex;gap:8px;">
            <button class="secondary" id="dlReportBtn" style="display:none" onclick="downloadReport()">Download rapor.md</button>
            <button class="secondary" id="copyJsonBtn" style="display:none" onclick="copyJson()">Copy JSON</button>
          </span>
        </h2>

        <div id="scanBanner" class="banner"></div>

        <div class="kpis" id="kpiBox" style="display:none">
          <div class="kpi"><div class="num" id="kpiTotal">0</div><div class="lbl">Findings</div></div>
          <div class="kpi"><div class="num" id="kpiHigh" style="color:var(--high)">0</div><div class="lbl">Crit / High</div></div>
          <div class="kpi"><div class="num" id="kpiChunks">0</div><div class="lbl">Chunks</div></div>
          <div class="kpi"><div class="num" id="kpiTime">0s</div><div class="lbl">Elapsed</div></div>
        </div>

        <div id="resultsContainer">
          <div class="empty">
            Upload a file or paste source code and click <strong>Run Security Scan</strong>.<br />
            All analysis runs 100% locally via Ollama + Hybrid RAG.
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 2: RAG EXPLORER -->
  <div id="tab-rag" class="tab-panel">
    <div class="card">
      <h2>Local Hybrid RAG Knowledge Base Search (BM25 + nomic-embed-text)</h2>
      <div class="row">
        <input type="text" id="ragQuery" style="flex:3;min-width:240px;" value="strcpy buffer overflow" placeholder="Enter vulnerable code snippet or query (e.g. strcpy, SQL injection, path traversal)..." />
        <select id="ragTopK" style="max-width:120px;">
          <option value="2">Top 2</option>
          <option value="3" selected>Top 3</option>
          <option value="5">Top 5</option>
        </select>
        <button class="primary" style="flex:0 0 auto;min-width:140px;" onclick="runRagSearch()">Search RAG</button>
      </div>
      <div id="ragResults">
        <div class="empty">Query the local 7,448-document vulnerability knowledge base to retrieve matching CWEs and secure patches.</div>
      </div>
    </div>
  </div>
</div>

<script>
let lastResult = null;
let timerHandle = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function switchTab(name, btn) {
  document.querySelectorAll('.tab-panel').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
}

async function fetchStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    const box = document.getElementById('statusPills');
    const ollamaCls = data.ollama_online ? 'ok' : 'warn';
    const ragCls = data.rag_ready ? 'ok' : 'warn';
    box.innerHTML = `
      <span class="pill ok">HF_HUB_OFFLINE=1</span>
      <span class="pill ${ollamaCls}">Ollama: ${data.ollama_online ? esc(data.model) : 'Offline'}</span>
      <span class="pill ${ragCls}">RAG: ${data.rag_ready ? esc(data.rag_docs) + ' docs' : 'Not Indexed'}</span>
    `;
  } catch (e) {
    document.getElementById('statusPills').innerHTML = '<span class="pill warn">Status unavailable</span>';
  }
}

async function loadSample() {
  const res = await fetch('/api/sample');
  const data = await res.json();
  document.getElementById('filename').value = data.filename;
  document.getElementById('lang').value = data.lang;
  document.getElementById('codeEditor').value = data.code;
}

function clearInput() {
  document.getElementById('codeEditor').value = '';
  document.getElementById('filename').value = 'snippet.c';
  document.getElementById('resultsContainer').innerHTML = '<div class="empty">Cleared. Upload a file or paste code to scan.</div>';
  document.getElementById('kpiBox').style.display = 'none';
  document.getElementById('dlReportBtn').style.display = 'none';
  document.getElementById('copyJsonBtn').style.display = 'none';
  document.getElementById('scanBanner').className = 'banner';
  lastResult = null;
}

function inferLang(name) {
  const ext = (name.split('.').pop() || '').toLowerCase();
  const map = {c:'c', h:'c', cpp:'cpp', cc:'cpp', cxx:'cpp', hpp:'cpp', py:'python', java:'java', php:'php', js:'js', ts:'js'};
  return map[ext] || 'auto';
}

function handleFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById('filename').value = file.name;
    document.getElementById('lang').value = inferLang(file.name);
    document.getElementById('codeEditor').value = String(reader.result || '');
    if (document.getElementById('autoScanUpload').checked) {
      runScan();
    }
  };
  reader.readAsText(file);
}

const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
fileInput.addEventListener('change', e => handleFile(e.target.files[0]));
dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', e => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});

async function runScan() {
  const code = document.getElementById('codeEditor').value;
  const filename = document.getElementById('filename').value.trim() || 'snippet.c';
  const lang = document.getElementById('lang').value;
  const mode = document.getElementById('mode').value;
  const use_rag = document.getElementById('useRag').checked;
  const verify = document.getElementById('useVerify').checked;
  const use_tools = document.getElementById('useTools').checked;

  const banner = document.getElementById('scanBanner');
  if (!code.trim()) {
    banner.className = 'banner show error';
    banner.textContent = 'Please upload a file or paste source code before scanning.';
    return;
  }

  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  const started = Date.now();
  banner.className = 'banner show';
  const updateBanner = () => {
    const sec = ((Date.now() - started) / 1000).toFixed(1);
    banner.innerHTML = `<span><span class="spinner"></span>Scanning <strong>${esc(filename)}</strong> in <strong>${esc(mode)}</strong> mode (local Ollama + ${use_rag ? 'Hybrid RAG' : 'No RAG'})...</span><span>${sec}s</span>`;
  };
  updateBanner();
  timerHandle = setInterval(updateBanner, 300);

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({filename, code, lang, mode, use_rag, verify, use_tools})
    });
    const data = await res.json();
    clearInterval(timerHandle);
    if (!res.ok || !data.ok) {
      throw new Error(data.error || 'Scan failed');
    }
    lastResult = data;
    banner.className = 'banner show';
    banner.innerHTML = `<span>Scan completed in <strong>${data.elapsed_sec.toFixed(2)}s</strong> (mode: <strong>${esc(data.mode)}</strong>)</span><span>${data.findings.length} finding(s)</span>`;
    renderResults(data);
  } catch (err) {
    clearInterval(timerHandle);
    banner.className = 'banner show error';
    banner.textContent = 'Error: ' + err.message;
  } finally {
    btn.disabled = false;
  }
}

function renderResults(data) {
  const findings = data.findings || [];
  const cov = data.coverage || {};
  document.getElementById('kpiBox').style.display = 'grid';
  document.getElementById('dlReportBtn').style.display = data.report_md ? 'inline-block' : 'none';
  document.getElementById('copyJsonBtn').style.display = 'inline-block';

  const critHigh = findings.filter(f => ['critical','high'].includes(String(f.severity).toLowerCase())).length;
  document.getElementById('kpiTotal').textContent = findings.length;
  document.getElementById('kpiHigh').textContent = critHigh;
  document.getElementById('kpiChunks').textContent = `${cov.chunks_scanned ?? 0}/${cov.chunks_total ?? 0}`;
  document.getElementById('kpiTime').textContent = `${Number(data.elapsed_sec || 0).toFixed(1)}s`;

  const box = document.getElementById('resultsContainer');
  if (!findings.length) {
    box.innerHTML = '<div class="empty" style="color:#86efac;">No vulnerabilities detected above the confidence threshold.</div>';
    return;
  }
  box.innerHTML = findings.map((f, i) => {
    const sev = String(f.severity || 'medium').toLowerCase();
    const conf = (Number(f.confidence || 0) * 100).toFixed(0) + '%';
    const ver = f.verified ? `<span class="badge ver">${esc(f.verified)}</span>` : '';
    return `
      <div class="finding ${esc(sev)}">
        <div class="finding-head">
          <span class="badge ${esc(sev)}">#${i + 1} ${esc(sev)}</span>
          <span class="badge cwe">${esc(f.cwe)}</span>
          <span class="pill">${esc(f.vuln_class || '')}</span>
          ${ver}
          <span class="meta-line">${esc(f.file)}:${esc(f.line_start)} &bull; conf ${conf}</span>
        </div>
        <p><strong>${esc(f.description || f.vuln_type || f.cwe)}</strong></p>
        ${f.evidence ? `<div class="sec-label">Evidence</div><pre>${esc(f.evidence)}</pre>` : ''}
        ${f.reasoning ? `<div class="sec-label">Reasoning</div><p>${esc(f.reasoning)}</p>` : ''}
        ${f.exploit_hint ? `<div class="sec-label">Exploit Scenario</div><p>${esc(f.exploit_hint)}</p>` : ''}
        ${f.fix ? `<div class="sec-label">Recommended Fix</div><pre>${esc(f.fix)}</pre>` : ''}
        ${f.verifier_note ? `<div class="sec-label">Verifier Judge Note</div><p>${esc(f.verifier_note)}</p>` : ''}
      </div>
    `;
  }).join('');
}

function downloadReport() {
  if (!lastResult || !lastResult.report_md) return;
  const blob = new Blob([lastResult.report_md], {type: 'text/markdown;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'rapor.md';
  a.click();
}

function copyJson() {
  if (!lastResult) return;
  navigator.clipboard.writeText(JSON.stringify(lastResult.findings, null, 2));
}

async function runRagSearch() {
  const query = document.getElementById('ragQuery').value.trim();
  const top_k = Number(document.getElementById('ragTopK').value || 3);
  const box = document.getElementById('ragResults');
  if (!query) return;
  box.innerHTML = '<div class="empty"><span class="spinner"></span>Searching local Hybrid RAG index...</div>';
  try {
    const res = await fetch('/api/rag_query', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({query, top_k})
    });
    const data = await res.json();
    const items = data.results || [];
    if (!items.length) {
      box.innerHTML = '<div class="empty">No matching RAG examples found (ensure data/rag_index.json exists).</div>';
      return;
    }
    box.innerHTML = items.map((r, i) => `
      <div class="finding low">
        <div class="finding-head">
          <span class="badge cwe">#${i + 1} ${esc(r.cwe)}</span>
          <span class="pill">${esc(r.vuln_class)}</span>
          <span class="pill">${esc(r.lang)}</span>
          <span class="meta-line">score: ${Number(r.score || 0).toFixed(4)} &bull; ${esc(r.id)}</span>
        </div>
        <p>${esc(r.rule_summary)}</p>
        <div class="sec-label">Vulnerable Pattern</div>
        <pre>${esc(r.vulnerable_code)}</pre>
        <div class="sec-label">Secure Patch</div>
        <pre>${esc(r.secure_code)}</pre>
      </div>
    `).join('');
  } catch (err) {
    box.innerHTML = `<div class="empty" style="color:#fca5a5;">RAG search error: ${esc(err.message)}</div>`;
  }
}

fetchStatus();
</script>
</body>
</html>
"""


def _load_config() -> dict[str, Any]:
    cfg_path = PROJECT_ROOT / "config.json"
    with cfg_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else {}


def _check_status() -> dict[str, Any]:
    cfg = _load_config()
    base_url = str(cfg.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
    ollama_online = False
    try:
        req = urllib.request.Request(base_url + "/api/tags")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=2) as resp:
            if resp.status == 200:
                ollama_online = True
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        ollama_online = False

    index_path = PROJECT_ROOT / str(cfg.get("rag_index_path", "data/rag_index.json"))
    split_path = PROJECT_ROOT / str(cfg.get("rag_split_path", "data/rag_split.json"))
    rag_docs = 0
    if split_path.is_file():
        try:
            rag_docs = len(json.loads(split_path.read_text(encoding="utf-8")).get("train", []))
        except (OSError, json.JSONDecodeError):
            rag_docs = 0

    return {
        "ollama_online": ollama_online,
        "model": cfg.get("model", "qwen2.5-coder:7b"),
        "embed_model": cfg.get("embed_model", "nomic-embed-text"),
        "rag_ready": index_path.is_file(),
        "rag_docs": rag_docs,
    }


def _safe_filename(name: str, lang: str) -> str:
    clean = Path(name or "snippet.c").name.strip()
    if not clean or clean in {".", ".."}:
        clean = "snippet"
    if "." not in clean:
        clean += EXT_BY_LANG.get(lang.lower(), ".c")
    return clean


def _execute_scan(payload: dict[str, Any]) -> dict[str, Any]:
    import pipeline

    code = str(payload.get("code", ""))
    if not code.strip():
        raise ValueError("Source code cannot be empty")
    lang = str(payload.get("lang", "auto")).lower()
    filename = _safe_filename(str(payload.get("filename", "snippet.c")), lang)
    mode = str(payload.get("mode", "fast")).lower()
    if mode not in {"auto", "deep", "group", "fast"}:
        mode = "fast"

    cfg = _load_config()
    cfg["scan_mode"] = mode
    if not payload.get("use_rag", True):
        cfg["rag_top_k"] = 0
    cfg["verify"] = bool(payload.get("verify", False))
    cfg["use_tools"] = bool(payload.get("use_tools", False))

    started = time.monotonic()
    with SCAN_LOCK:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / filename
            target.write_text(code, encoding="utf-8")
            out_dir = Path(tmp) / "out"
            cfg["output_dir"] = str(out_dir)
            result = pipeline.run(str(target), cfg)
            report_path = Path(result.get("report_path", out_dir / "rapor.md"))
            report_md = report_path.read_text(encoding="utf-8") if report_path.is_file() else ""

    elapsed = time.monotonic() - started
    return {
        "ok": True,
        "mode": result.get("mode", mode),
        "elapsed_sec": round(elapsed, 2),
        "coverage": result.get("coverage", {}),
        "findings": result.get("findings", []),
        "report_md": report_md,
    }


class ZeroDayHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 5 * 1024 * 1024:
            raise ValueError("Request body empty or exceeds 5 MB limit")
        raw = self.rfile.read(length).decode("utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def do_GET(self) -> None:
        if self.path in {"/", "/index.html"}:
            self._send_html(HTML_PAGE)
        elif self.path == "/api/status":
            self._send_json(HTTPStatus.OK, _check_status())
        elif self.path == "/api/sample":
            self._send_json(HTTPStatus.OK, {"filename": "demo_vuln.c", "lang": "c", "code": SAMPLE_C_CODE})
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
            if self.path == "/api/scan":
                self._send_json(HTTPStatus.OK, _execute_scan(payload))
            elif self.path == "/api/rag_query":
                import rag_engine
                query = str(payload.get("query", "")).strip()
                top_k = max(1, min(10, int(payload.get("top_k", 3))))
                results = rag_engine.retrieve_similar(query, top_k=top_k) if query else []
                self._send_json(HTTPStatus.OK, {"ok": True, "results": results})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})


def _self_test() -> int:
    from unittest.mock import patch
    import scanner

    server = ThreadingHTTPServer(("127.0.0.1", 0), ZeroDayHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{port}"

    def fake_chat(system: str, user: str, schema: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
        return {
            "reasoning": "Unbounded strcpy into 32-byte buffer.",
            "findings": [{
                "id": "ui-test", "file": "demo_vuln.c", "line_start": 9, "line_end": 9,
                "cwe": "CWE-120", "vuln_class": "memory", "vuln_type": "Classic Buffer Overflow",
                "severity": "high", "confidence": 0.95,
                "reasoning": "strcpy copies untrusted input without size check.",
                "description": "Stack buffer overflow via strcpy.",
                "evidence": "strcpy(buf, user_input);",
                "fix": "snprintf(buf, sizeof(buf), \"%s\", user_input);",
                "exploit_hint": "Supply >32 bytes.",
                "source": "scanner", "tool_trace": [], "verified": None, "verifier_note": "",
            }],
            "tool_request": None,
        }

    try:
        with opener.open(base + "/", timeout=5) as r:
            assert r.status == 200 and b"ZeroDayAgent Web UI" in r.read()
        with opener.open(base + "/api/status", timeout=5) as r:
            st = json.loads(r.read().decode("utf-8"))
            assert "ollama_online" in st and "rag_ready" in st
        req = urllib.request.Request(
            base + "/api/scan",
            data=json.dumps({
                "filename": "demo_vuln.c",
                "code": SAMPLE_C_CODE,
                "lang": "c",
                "mode": "fast",
                "use_rag": True,
                "verify": False,
                "use_tools": False,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with patch.object(scanner, "chat_json", side_effect=fake_chat):
            with opener.open(req, timeout=15) as r:
                out = json.loads(r.read().decode("utf-8"))
                assert out["ok"] and len(out["findings"]) >= 1 and "CWE-120" in out["report_md"]
        print("[PASS] web_ui.py self-test succeeded (GET /, /api/status, POST /api/scan).")
        return 0
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    os.system("")
    parser = argparse.ArgumentParser(description="ZeroDayAgent Local Offline Web UI (Stdlib Only)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic HTTP API self-test")
    args = parser.parse_args()

    if args.self_test:
        return _self_test()

    server = ThreadingHTTPServer((args.host, args.port), ZeroDayHandler)
    url = f"http://{args.host}:{args.port}"
    print(f"=== ZeroDayAgent Local Web UI (100% Offline, Stdlib Only) ===")
    print(f"Listening on: {url}")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Web UI...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
