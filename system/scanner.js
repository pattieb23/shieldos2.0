/**
 * system/scanner.js — ShieldOS Full Scan Engine
 *
 * Checks:
 *  1. Windows Defender status & any existing threat history
 *  2. Running processes flagged as suspicious
 *  3. Registry autorun / persistence keys
 *  4. File-system scan of common threat locations (signature matching)
 */

'use strict';

const fs          = require('fs');
const path        = require('path');
const os          = require('os');
const { execSync } = require('child_process');
const { BrowserWindow } = require('electron');

// ─── Cancellation flag ────────────────────────────────────────────────────────
let _cancelled = false;
function cancelScan() { _cancelled = true; }

// ─── File-name threat signatures ─────────────────────────────────────────────
const THREAT_SIGNATURES = [
  { name: 'Trojan.GenericKD',     severity: 'Critical', pattern: /crack_setup|keygen|patch\.exe/i },
  { name: 'Adware.BrowseFox',     severity: 'High',     pattern: /bhelper\.dll|browsehelper/i },
  { name: 'PUP.Toolbar',          severity: 'Medium',   pattern: /toolbarapp|toolbar(?:setup|install)\.exe/i },
  { name: 'Ransomware.WannaCry',  severity: 'Critical', pattern: /wncry|wannacry|@please_read/i },
  { name: 'Spyware.AgentTesla',   severity: 'High',     pattern: /agentTesla|agenttesla/i },
  { name: 'Backdoor.NjRAT',       severity: 'Critical', pattern: /njrat|nj\.rat/i },
  { name: 'PUP.CoinMiner',        severity: 'High',     pattern: /xmrig|minerd|cpuminer/i },
  { name: 'Trojan.Emotet',        severity: 'Critical', pattern: /emotet/i },
  { name: 'Adware.InstallCore',   severity: 'Medium',   pattern: /installcore|ic_installer/i },
  { name: 'PUP.OpenCandy',        severity: 'Low',      pattern: /opencandy/i },
];

// ─── Suspicious process names ─────────────────────────────────────────────────
const SUSPICIOUS_PROCESSES = [
  { name: 'Miner.XMRig',        severity: 'High',     pattern: /xmrig|minerd|cpuminer/i },
  { name: 'RAT.NjRAT',          severity: 'Critical', pattern: /^njrat|nj\.rat/i },
  { name: 'Keylogger.Generic',  severity: 'High',     pattern: /keylog/i },
  { name: 'Spyware.Generic',    severity: 'High',     pattern: /spyware|spyhunter4/i },
  { name: 'Adware.SearchProtect', severity: 'Medium', pattern: /searchprotect|cltmng/i },
  { name: 'PUP.AskToolbar',     severity: 'Low',      pattern: /asktoolbar|apntoolbar/i },
  { name: 'Backdoor.Poison',    severity: 'Critical', pattern: /poisonivy/i },
];

// ─── Registry persistence paths to check ─────────────────────────────────────
const REGISTRY_CHECKS = [
  'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
  'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
  'HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
  'HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
];

// Values in Winlogon that malware sometimes hijacks
const WINLOGON_HIJACK_VALUES = ['Shell', 'Userinit'];
const SAFE_WINLOGON = {
  Shell:    /^explorer\.exe\s*$/i,
  Userinit: /userinit\.exe/i,
};

// ─── Helpers ──────────────────────────────────────────────────────────────────
function send(win, channel, data) {
  try {
    if (win && !win.isDestroyed()) win.webContents.send(channel, data);
  } catch (_) {}
}

function ps(command, timeoutMs = 20000) {
  try {
    return execSync(
      `powershell -NoProfile -NonInteractive -Command "${command}"`,
      { encoding: 'utf8', timeout: timeoutMs, windowsHide: true }
    ).trim();
  } catch (e) {
    return '';
  }
}

// ─── Phase 1: Windows Defender ────────────────────────────────────────────────
function checkWindowsDefender() {
  const threats = [];

  // 1a. Defender service / real-time protection status
  const statusJson = ps(
    `Get-MpComputerStatus | Select-Object AMRunningMode,RealTimeProtectionEnabled,AntivirusEnabled,AntispywareEnabled,NISEnabled,QuickScanAge,FullScanAge | ConvertTo-Json -Compress`,
    15000
  );

  let defenderStatus = null;
  if (statusJson) {
    try { defenderStatus = JSON.parse(statusJson.replace(/^\uFEFF/, '')); } catch (_) {}
  }

  // 1b. Pull any existing Defender threat detections
  const threatJson = ps(
    `Get-MpThreatDetection | Select-Object ThreatName,SeverityID,Resources,ProcessName,DetectionTime,CurrentThreatExecutionStatusID | ConvertTo-Json -Compress`,
    20000
  );

  if (threatJson) {
    let raw;
    try { raw = JSON.parse(threatJson.replace(/^\uFEFF/, '')); } catch (_) { raw = null; }
    if (raw) {
      const items = Array.isArray(raw) ? raw : [raw];
      for (const t of items) {
        const sevMap = { 1: 'Low', 2: 'Medium', 4: 'High', 5: 'Critical' };
        const sev = sevMap[t.SeverityID] || 'Medium';
        const resources = Array.isArray(t.Resources)
          ? t.Resources.join(', ')
          : (t.Resources || 'Unknown path');
        threats.push({
          source:   'Windows Defender',
          name:     t.ThreatName || 'Unknown Threat',
          severity: sev,
          path:     resources,
          process:  t.ProcessName || '',
          date:     t.DetectionTime || new Date().toLocaleString(),
          status:   'quarantined',
          detail:   'Detected by Windows Defender threat history',
        });
      }
    }
  }

  return { defenderStatus, threats };
}

// ─── Phase 2: Running processes ───────────────────────────────────────────────
function checkRunningProcesses() {
  const threats = [];

  const procJson = ps(
    `Get-Process | Select-Object Name,Id,Path,CPU | ConvertTo-Json -Compress`,
    15000
  );

  if (!procJson) return threats;

  let procs;
  try { procs = JSON.parse(procJson.replace(/^\uFEFF/, '')); } catch (_) { return threats; }
  if (!Array.isArray(procs)) procs = [procs];

  for (const proc of procs) {
    const pname = (proc.Name || '').toLowerCase();
    const ppath = (proc.Path || '').toLowerCase();
    for (const sig of SUSPICIOUS_PROCESSES) {
      if (sig.pattern.test(pname) || sig.pattern.test(ppath)) {
        threats.push({
          source:   'Process Scanner',
          name:     sig.name,
          severity: sig.severity,
          path:     proc.Path || `[PID ${proc.Id}] ${proc.Name}`,
          process:  proc.Name,
          date:     new Date().toLocaleString(),
          status:   'active',
          detail:   `Suspicious process running: ${proc.Name} (PID ${proc.Id})`,
        });
        break;
      }
    }
  }

  return threats;
}

// ─── Phase 3: Registry persistence ───────────────────────────────────────────
function checkRegistry() {
  const threats = [];

  for (const regPath of REGISTRY_CHECKS) {
    const out = ps(`reg query "${regPath}" 2>$null`, 8000);
    if (!out) continue;

    const lines = out.split('\n').map(l => l.trim()).filter(Boolean);
    for (const line of lines) {
      // reg query output: "    ValueName    REG_SZ    Data"
      const match = line.match(/^(\S+)\s+REG_\w+\s+(.+)$/);
      if (!match) continue;

      const [, valueName, valueData] = match;

      // Check Winlogon hijack
      if (regPath.includes('Winlogon') && WINLOGON_HIJACK_VALUES.includes(valueName)) {
        const safeRx = SAFE_WINLOGON[valueName];
        if (safeRx && !safeRx.test(valueData.trim())) {
          threats.push({
            source:   'Registry Scanner',
            name:     `Hijack.Winlogon.${valueName}`,
            severity: 'Critical',
            path:     `${regPath}\\${valueName}`,
            process:  '',
            date:     new Date().toLocaleString(),
            status:   'suspicious',
            detail:   `Winlogon ${valueName} modified: "${valueData.trim()}"`,
          });
        }
        continue;
      }

      // Check for suspicious executable paths in autorun
      const dataLow = valueData.toLowerCase();
      const suspiciousPaths = [
        /\\appdata\\local\\temp\\/i,
        /\\users\\public\\/i,
        /powershell.*-enc/i,
        /wscript|cscript/i,
        /regsvr32.*scrobj/i,
        /mshta/i,
        /rundll32.*javascript/i,
      ];
      for (const rx of suspiciousPaths) {
        if (rx.test(dataLow)) {
          threats.push({
            source:   'Registry Scanner',
            name:     'Persistence.SuspiciousAutorun',
            severity: 'High',
            path:     `${regPath}\\${valueName}`,
            process:  '',
            date:     new Date().toLocaleString(),
            status:   'suspicious',
            detail:   `Suspicious autorun entry: "${valueData.trim().substring(0, 120)}"`,
          });
          break;
        }
      }
    }
  }

  return threats;
}

// ─── Phase 4: File system scan ────────────────────────────────────────────────
async function scanDirectory(dirPath, results, win, depth = 0) {
  if (_cancelled) return;
  if (depth > 6) return; // don't recurse too deep

  let files;
  try {
    files = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return;
  }

  for (const file of files) {
    if (_cancelled) return;

    const fullPath = path.join(dirPath, file.name);

    if (file.isDirectory()) {
      await scanDirectory(fullPath, results, win, depth + 1);
    } else {
      results.scanned++;

      // Throttle UI updates — send every 25 files
      if (results.scanned % 25 === 0) {
        send(win, 'scan-progress', {
          phase:       'files',
          scanned:     results.scanned,
          currentFile: file.name,
          threats:     results.threats.length,
        });
        // Yield to event loop so IPC messages get sent
        await new Promise(r => setImmediate(r));
      }

      for (const sig of THREAT_SIGNATURES) {
        if (sig.pattern.test(file.name) || sig.pattern.test(fullPath)) {
          results.threats.push({
            source:   'File Scanner',
            name:     sig.name,
            severity: sig.severity,
            path:     fullPath,
            process:  '',
            date:     new Date().toLocaleString(),
            status:   'quarantined',
            detail:   `Matched signature: ${sig.name}`,
          });
          break;
        }
      }
    }
  }
}

// ─── Main entry point ─────────────────────────────────────────────────────────
async function runFullScan() {
  _cancelled = false;
  const win       = BrowserWindow.getAllWindows()[0];
  const startTime = Date.now();
  const allThreats = [];

  // ── Phase 1: Windows Defender ──────────────────────────
  send(win, 'scan-progress', { phase: 'defender', message: 'Checking Windows Defender status…' });
  await new Promise(r => setImmediate(r));

  const { defenderStatus, threats: defThreats } = checkWindowsDefender();
  allThreats.push(...defThreats);

  send(win, 'scan-progress', {
    phase:          'defender_done',
    defenderStatus,
    threatsFound:   defThreats.length,
  });
  await new Promise(r => setImmediate(r));

  if (_cancelled) return buildResult(allThreats, 0, startTime, defenderStatus, true);

  // ── Phase 2: Processes ─────────────────────────────────
  send(win, 'scan-progress', { phase: 'processes', message: 'Scanning running processes…' });
  await new Promise(r => setImmediate(r));

  const procThreats = checkRunningProcesses();
  allThreats.push(...procThreats);

  send(win, 'scan-progress', {
    phase:        'processes_done',
    threatsFound: procThreats.length,
  });
  await new Promise(r => setImmediate(r));

  if (_cancelled) return buildResult(allThreats, 0, startTime, defenderStatus, true);

  // ── Phase 3: Registry ──────────────────────────────────
  send(win, 'scan-progress', { phase: 'registry', message: 'Scanning registry persistence keys…' });
  await new Promise(r => setImmediate(r));

  const regThreats = checkRegistry();
  allThreats.push(...regThreats);

  send(win, 'scan-progress', {
    phase:        'registry_done',
    threatsFound: regThreats.length,
  });
  await new Promise(r => setImmediate(r));

  if (_cancelled) return buildResult(allThreats, 0, startTime, defenderStatus, true);

  // ── Phase 4: File system ───────────────────────────────
  send(win, 'scan-progress', { phase: 'files', message: 'Scanning file system…', scanned: 0 });
  await new Promise(r => setImmediate(r));

  const scanPaths = [
    path.join(os.homedir(), 'Downloads'),
    path.join(os.homedir(), 'AppData', 'Local', 'Temp'),
    path.join(os.homedir(), 'AppData', 'Roaming'),
    'C:\\Program Files',
    'C:\\Program Files (x86)',
    'C:\\Windows\\Temp',
  ];

  const fileResults = { scanned: 0, threats: [] };

  for (const scanPath of scanPaths) {
    if (_cancelled) break;
    if (fs.existsSync(scanPath)) {
      send(win, 'scan-progress', {
        phase:       'files',
        message:     `Scanning ${scanPath}…`,
        scanned:     fileResults.scanned,
        currentFile: '',
        threats:     allThreats.length + fileResults.threats.length,
      });
      await new Promise(r => setImmediate(r));
      await scanDirectory(scanPath, fileResults, win);
    }
  }

  allThreats.push(...fileResults.threats);

  return buildResult(allThreats, fileResults.scanned, startTime, defenderStatus, _cancelled);
}

function buildResult(threats, filesScanned, startTime, defenderStatus, cancelled) {
  return {
    scanned:        filesScanned,
    threats,
    threatCount:    threats.length,
    clean:          threats.length === 0,
    duration:       ((Date.now() - startTime) / 1000).toFixed(0) + 's',
    date:           new Date().toLocaleString(),
    defenderStatus,
    cancelled:      !!cancelled,
    // breakdown by source
    breakdown: {
      defender:  threats.filter(t => t.source === 'Windows Defender').length,
      processes: threats.filter(t => t.source === 'Process Scanner').length,
      registry:  threats.filter(t => t.source === 'Registry Scanner').length,
      files:     threats.filter(t => t.source === 'File Scanner').length,
    },
  };
}

module.exports = { runFullScan, cancelScan };
