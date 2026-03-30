const { execSync } = require('child_process');

// ─── Only show drivers that matter for performance/stability ──────────────────
const IMPORTANT_CLASSES = new Set([
  'display', 'net', 'media', 'hdaudio', 'bluetooth', 'usb', 'diskdrive',
  'scsiadapter', 'system', 'processor', 'battery', 'camera', 'biometric',
  'monitor', 'mouse', 'keyboard', 'audioendpoint', 'printer', 'xbox'
]);

const IMPORTANT_NAME_KEYWORDS = [
  'nvidia', 'amd', 'radeon', 'geforce', 'intel', 'realtek', 'wi-fi', 'wifi',
  'wireless', 'ethernet', 'lan', 'bluetooth', 'audio', 'sound', 'display',
  'graphics', 'gpu', 'nvme', 'ssd', 'chipset', 'network', 'usb', 'webcam',
  'camera', 'touchpad', 'trackpad', 'keyboard', 'mouse', 'thunderbolt',
  'storage', 'disk', 'raid', 'cpu', 'processor', 'battery', 'power',
  'samsung', 'seagate', 'western digital', 'wd ', 'logitech', 'corsair',
  'creative', 'focusrite'
];

function isImportantDriver(d) {
  const cls  = (d.DeviceClass || '').toLowerCase();
  const name = (d.DeviceName  || '').toLowerCase();
  if (IMPORTANT_CLASSES.has(cls)) return true;
  return IMPORTANT_NAME_KEYWORDS.some(kw => name.includes(kw));
}

function getDeviceIcon(name) {
  if (!name) return '🔧';
  const n = name.toLowerCase();
  if (n.includes('nvidia') || n.includes('geforce') || n.includes('radeon') || n.includes('amd') || n.includes('display') || n.includes('graphics') || n.includes('gpu')) return '🖥️';
  if (n.includes('audio') || n.includes('sound') || (n.includes('realtek') && !n.includes('ethernet')) || n.includes('speaker') || n.includes('mic') || n.includes('hdaudio')) return '🔊';
  if (n.includes('wi-fi') || n.includes('wifi') || n.includes('wireless') || n.includes('wlan') || n.includes('802.11')) return '📡';
  if (n.includes('bluetooth')) return '🔵';
  if (n.includes('webcam') || n.includes('camera') || n.includes('imaging')) return '📷';
  if (n.includes('keyboard')) return '⌨️';
  if (n.includes('mouse') || n.includes('touchpad') || n.includes('trackpad') || n.includes('pointing')) return '🖱️';
  if (n.includes('print')) return '🖨️';
  if (n.includes('nvme') || n.includes('ssd') || n.includes('seagate') || n.includes('western digital') || n.includes('wd ')) return '💾';
  if (n.includes('ethernet') || n.includes('lan') || (n.includes('realtek') && n.includes('pcie'))) return '🌐';
  if (n.includes('usb') && (n.includes('hub') || n.includes('host') || n.includes('controller') || n.includes('xhci'))) return '🔌';
  if (n.includes('battery') || n.includes('power') || n.includes('acpi')) return '🔋';
  if (n.includes('thunderbolt') || n.includes('chipset')) return '⚡';
  if (n.includes('raid') || n.includes('scsi') || n.includes('sata') || n.includes('storage') || n.includes('disk')) return '💿';
  return '🔧';
}

function parseWmiDate(wmiDate) {
  if (!wmiDate || typeof wmiDate !== 'string') return null;
  const match = wmiDate.match(/^(\d{4})(\d{2})(\d{2})/);
  if (!match) return null;
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const m = parseInt(match[2], 10) - 1;
  if (m < 0 || m > 11) return null;
  return `${months[m]} ${parseInt(match[3], 10)}, ${match[1]}`;
}

function driverAgeYears(wmiDate) {
  if (!wmiDate || typeof wmiDate !== 'string') return 0;
  const match = wmiDate.match(/^(\d{4})(\d{2})(\d{2})/);
  if (!match) return 0;
  const d = new Date(parseInt(match[1]), parseInt(match[2]) - 1, parseInt(match[3]));
  return (Date.now() - d.getTime()) / (1000 * 60 * 60 * 24 * 365);
}

function getDriverStatus(d) {
  const age  = driverAgeYears(d.DriverDate);
  const name = (d.DeviceName || '').toLowerCase();
  const isCritical = ['nvidia','amd','radeon','geforce','wi-fi','wifi','wireless',
    'audio','sound','ethernet','bluetooth','display','graphics'].some(k => name.includes(k));
  if (isCritical && age > 0.5) return 'needs-update';
  if (age > 1.5) return 'needs-update';
  return 'up-to-date';
}

function buildSearchQuery(name, manufacturer) {
  return `${name} latest stable driver download official`;
}

async function getDriverList() {
  try {
    const output = execSync(
      `powershell -NoProfile -Command "Get-WmiObject Win32_PnPSignedDriver | Where-Object { $_.DeviceName -ne $null -and $_.DeviceName -ne '' } | Select-Object DeviceName, DriverVersion, DriverDate, DeviceClass, Manufacturer | ConvertTo-Json -Compress"`,
      { encoding: 'utf8', timeout: 25000 }
    );

    let raw;
    try {
      raw = JSON.parse(output.trim().replace(/^\uFEFF/, ''));
    } catch {
      raw = JSON.parse(output.trim());
    }

    const items = Array.isArray(raw) ? raw : [raw];
    const seen  = new Set();

    const drivers = items
      .filter(d => d && d.DeviceName && d.DeviceName.trim())
      .filter(d => isImportantDriver(d))
      .filter(d => {
        const key = (d.DeviceName + '|' + d.DriverVersion).toLowerCase();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .map(d => ({
        name:         d.DeviceName.trim(),
        version:      d.DriverVersion    || 'Unknown',
        date:         parseWmiDate(d.DriverDate) || 'Unknown',
        rawDate:      d.DriverDate       || '',
        manufacturer: d.Manufacturer    || '',
        category:     d.DeviceClass      || 'Other',
        icon:         getDeviceIcon(d.DeviceName),
        status:       getDriverStatus(d),
        searchQuery:  buildSearchQuery(d.DeviceName, d.Manufacturer),
      }))
      .sort((a, b) => {
        if (a.status !== b.status) return a.status === 'needs-update' ? -1 : 1;
        return a.name.localeCompare(b.name);
      });

    return drivers;

  } catch (err) {
    console.error('Driver fetch failed:', err.message);
    return [];
  }
}

module.exports = { getDriverList };
