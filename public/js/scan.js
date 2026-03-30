// ─── State ───────────────────────────────────────────────
const ScanState = {
  IDLE:     'idle',
  SCANNING: 'scanning',
  DONE:     'done',
};

let state        = ScanState.IDLE;
let lastResult   = null;
let filesScanned = 0;
let threatsFound = 0;

const PHASES = [
  { key: 'defender',  icon: '🛡️', label: 'Defender'  },
  { key: 'processes', icon: '⚙️', label: 'Processes' },
  { key: 'registry',  icon: '🔑', label: 'Registry'  },
  { key: 'files',     icon: '📁', label: 'Files'     },
];
let currentPhaseIdx = -1;

let els = {};

// ─── Init ─────────────────────────────────────────────────
function initScanPage() {
  els = {
    page:           document.getElementById('page-scan'),
    phases:         document.querySelectorAll('.scan-phase'),
    progressFill:   document.getElementById('scan-progress-fill'),
    progressLabel:  document.getElementById('scan-progress-label'),
    progressCount:  document.getElementById('scan-progress-count'),
    statFiles:      document.getElementById('scan-stat-files'),
    statThreats:    document.getElementById('scan-stat-threats'),
    statProc:       document.getElementById('scan-stat-proc'),
    statReg:        document.getElementById('scan-stat-reg'),
    defenderBanner: document.getElementById('defender-banner'),
    defenderText:   document.getElementById('defender-banner-text'),
    defenderSub:    document.getElementById('defender-banner-sub'),
    defenderIcon:   document.getElementById('defender-banner-icon'),
    resultsArea:    document.getElementById('scan-results-area'),
    idleState:      document.getElementById('scan-idle-state'),
    cleanState:     document.getElementById('scan-clean-state'),
    btnStart:       document.getElementById('btn-scan-start'),
    btnCancel:      document.getElementById('btn-scan-cancel'),
    statBoxThreats: document.getElementById('stat-box-threats'),
    statBoxProc:    document.getElementById('stat-box-proc'),
    statBoxReg:     document.getElementById('stat-box-reg'),
  };

  if (els.btnStart)  els.btnStart.addEventListener('click',  startScan);
  if (els.btnCancel) els.btnCancel.addEventListener('click', cancelScan);

  window.shieldOS.onScanProgress(handleProgress);

  resetUI();
}

// ─── Start / Cancel ───────────────────────────────────────
async function startScan() {
  if (state === ScanState.SCANNING) return;

  state           = ScanState.SCANNING;
  filesScanned    = 0;
  threatsFound    = 0;
  currentPhaseIdx = -1;
  lastResult      = null;

  resetUI();
  setButtonState('scanning');
  showIdleState(false);
  showCleanState(false);

  try {
    const result = await window.shieldOS.runScan();
    lastResult = result;
    handleScanComplete(result);
  } catch (err) {
    console.error('Scan error:', err);
    setProgress(0, 'Scan failed — see console for details.', '');
    setButtonState('idle');
    state = ScanState.IDLE;
  }
}

async function cancelScan() {
  if (state !== ScanState.SCANNING) return;
  await window.shieldOS.cancelScan();
  setProgress(0, 'Scan cancelled.', '');
  setButtonState('idle');
  state = ScanState.IDLE;
}

// ─── Progress handler ─────────────────────────────────────
function handleProgress(data) {
  if (!data) return;
  var pct;

  switch (data.phase) {
    case 'defender':
      activatePhase(0);
      setProgress(10, 'Checking Windows Defender...', '');
      break;

    case 'defender_done':
      completePhase(0);
      updateDefenderBanner(data.defenderStatus);
      updateThreatStat('defender', data.threatsFound || 0);
      setProgress(25, 'Defender check complete.', (data.threatsFound || 0) + ' findings');
      break;

    case 'processes':
      activatePhase(1);
      setProgress(35, 'Scanning running processes...', '');
      break;

    case 'processes_done':
      completePhase(1);
      updateThreatStat('proc', data.threatsFound || 0);
      setProgress(50, 'Process scan complete.', (data.threatsFound || 0) + ' suspicious');
      break;

    case 'registry':
      activatePhase(2);
      setProgress(60, 'Scanning registry autorun keys...', '');
      break;

    case 'registry_done':
      completePhase(2);
      updateThreatStat('reg', data.threatsFound || 0);
      setProgress(72, 'Registry scan complete.', (data.threatsFound || 0) + ' suspicious');
      break;

    case 'files':
      activatePhase(3);
      filesScanned = data.scanned || filesScanned;
      pct = 72 + Math.min(26, Math.floor((filesScanned / 5000) * 26));
      setProgress(
        pct,
        data.message || (data.currentFile ? 'Scanning: ' + data.currentFile : 'Scanning files...'),
        filesScanned > 0 ? filesScanned.toLocaleString() + ' files' : ''
      );
      updateStatNum(els.statFiles, filesScanned);
      if (data.threats > threatsFound) {
        threatsFound = data.threats;
        updateStatNum(els.statThreats, threatsFound);
      }
      break;
  }
}

// ─── Scan complete ────────────────────────────────────────
function handleScanComplete(result) {
  state = ScanState.DONE;

  completePhase(3);
  setProgress(100, result.cancelled ? 'Scan cancelled.' : 'Scan complete!', '');

  // Final stat numbers — no optional chaining
  var procCount = (result.breakdown ? result.breakdown.processes : 0) || 0;
  var regCount  = (result.breakdown ? result.breakdown.registry  : 0) || 0;

  updateStatNum(els.statFiles,   result.scanned    || 0);
  updateStatNum(els.statThreats, result.threatCount || 0);
  updateStatNum(els.statProc,    procCount);
  updateStatNum(els.statReg,     regCount);

  // Colour the stat boxes
  if (procCount > 0) {
    if (els.statBoxProc) els.statBoxProc.classList.add('has-findings');
  }
  if (regCount > 0) {
    if (els.statBoxReg) els.statBoxReg.classList.add('has-findings');
  }
  if ((result.threatCount || 0) > 0) {
    if (els.statBoxThreats) els.statBoxThreats.classList.add('has-threats');
  }

  // Render results
  if (!result.cancelled && result.threats && result.threats.length > 0) {
    renderThreats(result.threats);
  } else if (!result.cancelled) {
    showCleanState(true);
  }

  setButtonState('done');

  // ── Update Home Page ──────────────────────────────────
  if (!result.cancelled) {
    var statusLabel = document.getElementById('statusLabel');
    if (statusLabel) {
      var threatText = result.threatCount > 0
        ? ('Warning: ' + result.threatCount + ' threat' + (result.threatCount > 1 ? 's' : '') + ' found')
        : 'Your system is secure';
      statusLabel.textContent = threatText + ' · Last scan: Just Now';
    }

   var scanCardValue = document.getElementById('homeScanValue');
if (scanCardValue) scanCardValue.textContent = 'Just now';

var scanCardSub = document.getElementById('homeScanSub');
if (scanCardSub) {
  scanCardSub.textContent = (result.scanned || 0).toLocaleString() + ' files checked';
}

var threatCardValue = document.getElementById('homeThreatValue');
if (threatCardValue) threatCardValue.textContent = result.threatCount || 0;

var threatCardSub = document.getElementById('homeThreatSub');
if (threatCardSub) {
  threatCardSub.textContent = result.threatCount > 0
    ? (result.threatCount + ' need attention')
    : 'All clear';
}

    var statusText = document.getElementById('statusText');
    if (statusText) {
      statusText.textContent = result.threatCount > 0 ? 'At Risk' : 'Protected';
    }

    var statusEmoji = document.getElementById('statusEmoji');
    if (statusEmoji) {
      statusEmoji.textContent = result.threatCount > 0 ? '⚠️' : '🛡️';
    }

    // Save result so threats page can read it
    window._lastScanResult = result;

    // Save to persistent history
    var historyEntry = {
      date:        new Date().toLocaleString(),
      scanned:     result.scanned     || 0,
      threatCount: result.threatCount || 0,
      duration:    result.duration    || '—',
      type:        'Full Scan',
      clean:       (result.threatCount || 0) === 0,
      threats:     result.threats     || [],
      breakdown:   result.breakdown   || {},
    };
    window.shieldOS.saveScanHistory(historyEntry);

// Update scan history page
var latestDate = document.getElementById('latestScanDate');
var latestFiles = document.getElementById('latestScanFiles');
var latestThreats = document.getElementById('latestScanThreats');
var latestDuration = document.getElementById('latestScanDuration');

if (latestDate) latestDate.textContent = 'Today · ' + new Date().toLocaleString();
if (latestFiles) latestFiles.textContent = (result.scanned || 0).toLocaleString();
if (latestThreats) latestThreats.textContent = result.threatCount || 0;
if (latestDuration) latestDuration.textContent = result.duration || '—';
  }
}

// ─── Render threat cards ──────────────────────────────────
function renderThreats(threats) {
  if (!els.resultsArea) return;

  var groups = {};
  for (var i = 0; i < threats.length; i++) {
    var t = threats[i];
    if (!groups[t.source]) groups[t.source] = [];
    groups[t.source].push(t);
  }

  var sourceLabels = {
    'Windows Defender': { icon: '🛡️', label: 'Windows Defender Findings' },
    'Process Scanner':  { icon: '⚙️', label: 'Suspicious Processes'      },
    'Registry Scanner': { icon: '🔑', label: 'Registry Persistence'       },
    'File Scanner':     { icon: '📁', label: 'File Threats'               },
  };

  var html = '';
  var sources = Object.keys(groups);
  for (var s = 0; s < sources.length; s++) {
    var source = sources[s];
    var items  = groups[source];
    var meta   = sourceLabels[source] || { icon: '⚠️', label: source };
    html += '<div class="scan-result-group-label">' + meta.icon + ' ' + meta.label + '</div>';

    for (var j = 0; j < items.length; j++) {
      var item     = items[j];
      var sevClass = (item.severity || 'medium').toLowerCase();
      html += '<div class="scan-threat-card sev-' + sevClass + '">';
      html += '  <div class="scan-threat-top">';
      html += '    <span class="scan-threat-name">'  + escHtml(item.name)                    + '</span>';
      html += '    <span class="sev-badge ' + sevClass + '">' + escHtml(item.severity || 'Medium') + '</span>';
      html += '  </div>';
      html += '  <div class="scan-threat-source">'  + escHtml(item.source)                  + '</div>';
      if (item.detail) html += '<div class="scan-threat-detail">' + escHtml(item.detail) + '</div>';
      if (item.path)   html += '<div class="scan-threat-path">'   + escHtml(item.path)   + '</div>';
      html += '  <div class="scan-threat-meta">';
      html += '    <span>Status: ' + escHtml(item.status || 'detected') + '</span>';
      if (item.process) html += '<span>Process: ' + escHtml(item.process) + '</span>';
      html += '    <span>' + escHtml(item.date || '') + '</span>';
      html += '  </div>';
      html += '</div>';
    }
  }

  els.resultsArea.innerHTML = html;
}

// ─── Defender banner ──────────────────────────────────────
function updateDefenderBanner(status) {
  if (!els.defenderBanner || !status) return;

var rtEnabled = status.RealTimeProtectionEnabled;
var avEnabled = status.AntivirusEnabled;
var quickAge  = (status.QuickScanAge > 10000 || status.QuickScanAge < 0) ? null : status.QuickScanAge;
var fullAge   = (status.FullScanAge  > 10000 || status.FullScanAge  < 0) ? null : status.FullScanAge;

  var cls  = 'ok';
  var icon = '✅';
  var text = 'Windows Defender is active and protecting your device.';
  var sub  = '';

  if (rtEnabled === false || avEnabled === false) {
    cls  = 'error';
    icon = '🚨';
    text = 'Windows Defender real-time protection is DISABLED.';
    sub  = 'Your device may be at risk. Enable protection in Windows Security.';
  } else if (quickAge !== null && quickAge > 7) {
    cls  = 'warn';
    icon = '⚠️';
    text = 'Last quick scan was ' + quickAge + ' day' + (quickAge !== 1 ? 's' : '') + ' ago.';
    sub  = 'Consider running a Windows Defender quick scan soon.';
  }

  if (fullAge !== null && fullAge > 30 && cls === 'ok') {
    cls  = 'warn';
    icon = '⚠️';
    text = 'No full scan in ' + fullAge + ' days.';
    sub  = 'A full Windows Defender scan is recommended.';
  }

  els.defenderBanner.className     = 'defender-banner ' + cls + ' visible';
  els.defenderIcon.textContent     = icon;
  els.defenderText.textContent     = text;
  if (sub) {
    els.defenderSub.textContent    = sub;
    els.defenderSub.style.display  = 'block';
  } else {
    els.defenderSub.style.display  = 'none';
  }
}

// ─── UI helpers ───────────────────────────────────────────
function activatePhase(idx) {
  currentPhaseIdx = idx;
  if (!els.phases) return;
  els.phases.forEach(function(el, i) {
    el.classList.toggle('active', i === idx);
    el.classList.toggle('done',   i < idx);
  });
}

function completePhase(idx) {
  if (!els.phases) return;
  els.phases.forEach(function(el, i) {
    el.classList.toggle('active', false);
    el.classList.toggle('done',   i <= idx);
  });
}

function setProgress(pct, label, count) {
  if (els.progressFill) {
    els.progressFill.style.width = Math.min(100, pct) + '%';
    els.progressFill.classList.toggle('idle', pct === 0);
  }
  if (els.progressLabel && label != null) els.progressLabel.textContent = label;
  if (els.progressCount && count != null) els.progressCount.textContent = count;
}

function updateStatNum(el, num) {
  if (el) el.textContent = num.toLocaleString();
}

function updateThreatStat(type, n) {
  if (type === 'proc' && els.statProc) els.statProc.textContent = n;
  if (type === 'reg'  && els.statReg)  els.statReg.textContent  = n;
}

function setButtonState(mode) {
  if (els.btnStart) {
    els.btnStart.disabled  = (mode === 'scanning');
    els.btnStart.innerHTML = mode === 'done'
      ? '<span>Scan Again</span>'
      : '<span>Start Full Scan</span>';
  }
  if (els.btnCancel) {
    els.btnCancel.style.display = (mode === 'scanning') ? 'block' : 'none';
  }
}

function showIdleState(visible) {
  if (els.idleState) els.idleState.style.display = visible ? 'flex' : 'none';
}

function showCleanState(visible) {
  if (!els.cleanState) return;
  if (visible) {
    els.cleanState.style.display = 'flex';
    requestAnimationFrame(function() { els.cleanState.classList.add('visible'); });
  } else {
    els.cleanState.classList.remove('visible');
    els.cleanState.style.display = 'none';
  }
}

function resetUI() {
  if (els.phases) {
    els.phases.forEach(function(el) { el.classList.remove('active', 'done'); });
  }

  setProgress(0, 'Ready to scan.', '');

  updateStatNum(els.statFiles,   0);
  updateStatNum(els.statThreats, 0);
  updateStatNum(els.statProc,    0);
  updateStatNum(els.statReg,     0);

  if (els.statBoxThreats) els.statBoxThreats.classList.remove('has-threats', 'has-findings');
  if (els.statBoxProc)    els.statBoxProc.classList.remove('has-threats', 'has-findings');
  if (els.statBoxReg)     els.statBoxReg.classList.remove('has-threats', 'has-findings');

  if (els.defenderBanner) els.defenderBanner.classList.remove('visible');
  if (els.resultsArea)    els.resultsArea.innerHTML = '';

  showIdleState(state === ScanState.IDLE);
  showCleanState(false);
}

function escHtml(str) {
  return String(str)
    .replace(/&/g,  '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;');
}

// ─── Auto-init ────────────────────────────────────────────
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initScanPage);
} else {
  initScanPage();
}

window.ScanPage = { init: initScanPage, start: startScan, cancel: cancelScan };