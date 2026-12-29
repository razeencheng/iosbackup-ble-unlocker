/* Step 1: Self-hosted esptool-js Web Serial flasher with SHA-256 verification & frozen board snapshot (CSP: connect-src 'self') */
import { ESPLoader, Transport } from './esptool-js.bundle.js';
import { wireTopbarControls, showToast } from './theme.js';
import { getInitialLang, applyTranslations } from './i18n.js';
import { bytesToHex } from './crypto.js';
import { SerialProvClient } from './serial.js';

const USB_FILTERS = [
  { usbVendorId: 0x303a }, // Espressif USB-Serial/JTAG
  { usbVendorId: 0x10c4 }, // CP210x
  { usbVendorId: 0x1a86 }, // CH340/CH343
];

let lang = getInitialLang();
let selectedBoard = 'esp32c3';
let selectedPort = null;
let helloState = null;
let probePromise = null;
let isFlashing = false;
const serial = new SerialProvClient();

function u8ToBinaryString(u8) {
  let out = '';
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    out += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
  }
  return out;
}

function setBoard(board) {
  /* Never allow board selection mutation while a flash job is active. */
  if (isFlashing) return;
  selectedBoard = board;
  document.getElementById('boardC3')?.classList.toggle('selected', board === 'esp32c3');
  document.getElementById('boardS3')?.classList.toggle('selected', board === 'esp32s3');
  const skip = document.getElementById('skipFlashLink');
  if (skip) skip.href = `provision.html?board=${encodeURIComponent(board)}`;
}

function setControlsLocked(locked) {
  for (const id of ['flashBtn', 'boardC3', 'boardS3', 'connectSerialBtn', 'refreshHelloBtn']) {
    const el = document.getElementById(id);
    if (el) el.disabled = locked;
  }
}

function updateSerialBar(customState = null) {
  const dot = document.getElementById('serialDot');
  const txt = document.getElementById('serialStatusText');
  if (!dot || !txt) return;

  dot.classList.remove('is-error', 'is-warn');

  if (customState === 'probing') {
    dot.classList.add('is-warn');
    txt.textContent = lang === 'zh-CN' ? '正在检测开发板硬件状态…' : 'Detecting board hardware status…';
    return;
  }

  if (customState === 'flashing') {
    dot.classList.add('is-warn');
    txt.textContent = lang === 'zh-CN' ? '正在通过 USB 刷写固件…' : 'Flashing firmware over USB…';
    return;
  }

  if (!selectedPort) {
    dot.classList.add('is-error');
    txt.textContent = lang === 'zh-CN' ? '尚未连接开发板 USB 串口' : 'Board USB Serial not connected';
    return;
  }

  if (helloState) {
    const chip = (helloState.chip || 'esp32').toUpperCase();
    const fw = helloState.firmware_version || '1.0.0';
    const enc = helloState.nvs_hmac_encrypted
      ? (lang === 'zh-CN' ? '硬件加密已开' : 'HW NVS Enc ON')
      : (lang === 'zh-CN' ? '未烧录 eFuse' : 'eFuse not burned');
    const heapKB = helloState.free_heap ? `${Math.round(helloState.free_heap / 1024)}KB` : '-';
    txt.textContent = `${chip} v${fw} · ${enc} · Heap ${heapKB}`;
    return;
  }

  dot.classList.add('is-warn');
  txt.textContent =
    lang === 'zh-CN'
      ? '已选择 USB 串口（未检测到解锁伴侣固件，可直接点击下方刷写）'
      : 'USB Serial selected (companion firmware not detected — ready to flash below)';
}

/**
 * Briefly open the chosen port to query sys.hello, then immediately release it
 * so neither esptool-js nor provision.html ever hits a "port already open" lock.
 */
async function probePort(port) {
  if (!port || probePromise || isFlashing) return;
  selectedPort = port;
  helloState = null;
  updateSerialBar('probing');

  probePromise = (async () => {
    try {
      let attached = false;
      for (let attempt = 0; attempt < 3 && !attached; attempt++) {
        try {
          await serial.attachPort(port);
          attached = true;
        } catch (_) {
          await new Promise((r) => setTimeout(r, 350));
        }
      }
      if (!attached) throw new Error('Port temporarily busy');
      const res = await serial.sendCommand('sys.hello', {}, 2400);
      helloState = res;
      if (!isFlashing) {
        const chipNorm = String(res?.chip || '').toLowerCase().replace(/[^a-z0-9]/g, '');
        if (chipNorm.includes('esp32s3')) setBoard('esp32s3');
        else if (chipNorm.includes('esp32c3')) setBoard('esp32c3');
      }
    } catch (_) {
      // Expected on blank/factory-new boards or chips currently in ROM bootloader mode
      helloState = null;
    } finally {
      try {
        await serial.disconnect(false);
      } catch (_) {}
      probePromise = null;
      if (!isFlashing) updateSerialBar();
    }
  })();

  await probePromise;
}

async function handleConnectSerial() {
  if (isFlashing || probePromise) return;
  if (!('serial' in navigator)) {
    document.getElementById('browserWarn')?.classList.remove('hidden');
    return;
  }
  try {
    const port = await navigator.serial.requestPort({ filters: USB_FILTERS });
    await probePort(port);
  } catch (err) {
    if (err?.name !== 'NotFoundError') {
      showFlashError(err.message || String(err));
    }
  }
}

async function handleRefreshStatus() {
  if (isFlashing || probePromise) return;
  if (!('serial' in navigator)) return;
  if (selectedPort) {
    await probePort(selectedPort);
    return;
  }
  const ports = await navigator.serial.getPorts();
  if (ports.length === 1) {
    await probePort(ports[0]);
  } else {
    showToast(
      lang === 'zh-CN'
        ? '请先点击右侧「连接 / 选择 USB 串口」选择开发板'
        : 'Click "Connect / Select USB Port" first'
    );
  }
}

function setProgress(pct, label) {
  const wrap = document.getElementById('flashProgWrap');
  const fill = document.getElementById('flashFill');
  const pctEl = document.getElementById('flashPct');
  const lblEl = document.getElementById('flashLabel');
  wrap?.classList.remove('hidden');
  if (fill) fill.style.width = `${pct}%`;
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (lblEl) lblEl.textContent = label;
}

function appendFlashLog(line) {
  const wrap = document.getElementById('flashLogWrap');
  const pre = document.getElementById('flashLogPre');
  if (!wrap || !pre) return;
  wrap.classList.remove('hidden');
  pre.textContent += `${line}\n`;
  pre.scrollTop = pre.scrollHeight;
}

function showFlashError(msg) {
  const err = document.getElementById('flashErr');
  if (!err) return;
  err.textContent = msg;
  err.classList.remove('hidden');
}

async function runFlash() {
  if (isFlashing) return;
  const errBox = document.getElementById('flashErr');
  errBox?.classList.add('hidden');

  if (!('serial' in navigator)) {
    document.getElementById('browserWarn')?.classList.remove('hidden');
    showFlashError(lang === 'zh-CN' ? '当前浏览器不支持 Web Serial，请使用 Chrome/Edge 或 CLI。' : 'Web Serial not supported in this browser.');
    return;
  }

  /* Claim the flash lock BEFORE awaiting any in-flight probe so rapid clicks cannot spawn two Transports. */
  isFlashing = true;
  setControlsLocked(true);
  updateSerialBar('flashing');

  let transport = null;

  try {
    if (probePromise) {
      await probePromise;
    }
    const frozenBoard = selectedBoard;

    if (serial.isConnected()) {
      await serial.disconnect(false);
    }

    setProgress(5, lang === 'zh-CN' ? '读取本地固件清单…' : 'Loading firmware manifest…');
    const manRes = await fetch('firmware/manifest.json', { cache: 'no-store' });
    if (!manRes.ok) {
      if (manRes.status === 404) {
        throw new Error(
          lang === 'zh-CN'
            ? '未找到本地预编译固件（firmware/manifest.json 404）。直接 git clone 仓库不包含 .bin 二进制：请改用 GitHub Pages 托管网页、解压 Release 离线包（provisioner-offline-v*.zip），或先按 README 编译并生成本地固件清单。若开发板已刷好固件，可直接点左下角跳过第 1 步进入配网。'
            : 'Prebuilt firmware not found (firmware/manifest.json returned 404). Raw git clones do not include compiled .bin binaries — open the hosted GitHub Pages provisioner, extract provisioner-offline-v*.zip from Releases, or build firmware locally first. If your board is already flashed, skip straight to Step 2 below.'
        );
      }
      throw new Error(`Failed to load firmware/manifest.json (${manRes.status})`);
    }
    const manifest = await manRes.json();
    const entry = manifest?.builds?.[frozenBoard];
    if (!entry || !entry.file || !entry.sha256) {
      throw new Error(`No firmware build found for ${frozenBoard}`);
    }

    setProgress(12, lang === 'zh-CN' ? '加载本地固件并校验 SHA-256…' : 'Loading firmware & verifying SHA-256…');
    const binRes = await fetch(entry.file, { cache: 'no-store' });
    if (!binRes.ok) throw new Error(`Failed to load ${entry.file} (${binRes.status})`);
    const binBuf = new Uint8Array(await binRes.arrayBuffer());
    const hashBuf = new Uint8Array(await crypto.subtle.digest('SHA-256', binBuf));
    const actualSha = bytesToHex(hashBuf);
    if (actualSha.toLowerCase() !== entry.sha256.toLowerCase()) {
      throw new Error(`SHA-256 mismatch! Expected ${entry.sha256}, got ${actualSha}`);
    }
    appendFlashLog(`[OK] Verified ${entry.file} (${binBuf.length} bytes, sha256=${actualSha.slice(0, 16)}…)`);

    let port = selectedPort;
    if (!port) {
      setProgress(18, lang === 'zh-CN' ? '请在浏览器弹窗中选择 ESP32 USB 串口…' : 'Select ESP32 USB serial port…');
      port = await navigator.serial.requestPort({ filters: USB_FILTERS });
      selectedPort = port;
    }

    if (port.readable || port.writable) {
      try {
        await port.close();
      } catch (_) {}
    }

    transport = new Transport(port, true);
    const terminal = {
      clean() {},
      writeLine(data) { appendFlashLog(String(data)); },
      write(data) {
        const s = String(data).trim();
        if (s) appendFlashLog(s);
      },
    };

    const loader = new ESPLoader({
      transport,
      baudrate: 460800,
      romBaudrate: 115200,
      terminal,
    });

    setProgress(24, lang === 'zh-CN' ? '正在握手芯片引导程序…' : 'Connecting to chip bootloader…');
    const chip = await loader.main();
    appendFlashLog(`[OK] Detected chip: ${chip}`);

    /* Always validate detected chip against the FROZEN board image fetched above. */
    const chipNorm = String(chip).toLowerCase().replace(/[^a-z0-9]/g, '');
    if (!chipNorm.includes(frozenBoard)) {
      throw new Error(
        lang === 'zh-CN'
          ? `检测到芯片为 ${chip}，与当前待刷写的 ${frozenBoard.toUpperCase()} 固件不匹配，已中止刷写以防刷错。`
          : `Detected ${chip}, which does not match frozen ${frozenBoard.toUpperCase()} firmware image.`
      );
    }

    setProgress(30, lang === 'zh-CN' ? '正在写入固件到 Flash…' : 'Flashing firmware…');
    const binStr = u8ToBinaryString(binBuf);
    await loader.writeFlash({
      fileArray: [{ data: binStr, address: parseInt(entry.offset || '0x0', 16) }],
      flashSize: 'keep',
      flashMode: 'dio',
      flashFreq: 'keep',
      eraseAll: false,
      compress: true,
      reportProgress(_idx, written, total) {
        const p = Math.min(96, 30 + Math.round((written / Math.max(1, total)) * 66));
        setProgress(p, lang === 'zh-CN' ? `正在写入固件 (${written}/${total})…` : `Flashing (${written}/${total})…`);
      },
    });

    setProgress(98, lang === 'zh-CN' ? '正在重启开发板…' : 'Resetting board…');
    try {
      /* Explicit RTS pulse (DTR=false, RTS=true -> false) to exit stub flasher reliably on ESP32-C3/S3 USB-Serial/JTAG */
      await port.setSignals({ dataTerminalReady: false, requestToSend: true });
      await new Promise((r) => setTimeout(r, 120));
      await port.setSignals({ dataTerminalReady: false, requestToSend: false });
      await new Promise((r) => setTimeout(r, 200));
    } catch (_) {
      await loader.after('hard_reset');
    }
    await transport.disconnect();
    transport = null;

    setProgress(100, lang === 'zh-CN' ? '刷写完成！正在跳转到离线配网页…' : 'Flashed! Opening offline provisioner…');
    showToast(lang === 'zh-CN' ? '固件刷写完成，即将进入离线配网' : 'Firmware flashed — opening offline setup');
    setTimeout(() => {
      window.location.href = `provision.html?board=${encodeURIComponent(frozenBoard)}&flashed=1`;
    }, 1200);
  } catch (err) {
    appendFlashLog(`[ERR] ${err.message || err}`);
    showFlashError(err.message || String(err));
    try {
      if (transport) await transport.disconnect();
    } catch (_) {}
  } finally {
    isFlashing = false;
    setControlsLocked(false);
    updateSerialBar();
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  applyTranslations(lang);
  wireTopbarControls((nextLang) => {
    lang = nextLang;
    applyTranslations(lang);
    updateSerialBar();
  });

  if (!('serial' in navigator)) {
    document.getElementById('browserWarn')?.classList.remove('hidden');
  }

  document.getElementById('boardC3')?.addEventListener('click', () => setBoard('esp32c3'));
  document.getElementById('boardS3')?.addEventListener('click', () => setBoard('esp32s3'));
  document.getElementById('flashBtn')?.addEventListener('click', runFlash);
  document.getElementById('connectSerialBtn')?.addEventListener('click', handleConnectSerial);
  document.getElementById('refreshHelloBtn')?.addEventListener('click', handleRefreshStatus);
  setBoard('esp32c3');
  updateSerialBar();

  if ('serial' in navigator) {
    try {
      const ports = await navigator.serial.getPorts();
      if (ports.length === 1) {
        await probePort(ports[0]);
      }
    } catch (_) {}
  }
});
