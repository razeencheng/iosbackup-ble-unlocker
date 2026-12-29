/* Steps 2-4: Strict Offline Web Serial Provisioner (CSP: connect-src 'none') */
import { wireTopbarControls, showToast } from './theme.js';
import { getInitialLang, applyTranslations } from './i18n.js';
import {
  bytesToBase64,
  utf8ByteLen,
  validateDeviceIdHash,
  validatePasscode,
  validateBlePasskey,
  splitAndSealPasscode,
  buildPairingBundle,
} from './crypto.js';
import { SerialProvClient } from './serial.js';

let lang = getInitialLang();
let curStep = 2;
let helloState = null;
/* Monotonic connection epoch incremented on every board connect/disconnect to abort stale async callbacks. */
let connectionEpoch = 0;
/* Snapshot of the current session's committed provision (never fabricated on revisit or mixed across boards). */
let committedSession = null;
let finalBundle = null;
let pairTimer = null;
let pairPollTimeout = null;
let stepAdvanceTimer = null;
let inPairingSession = false;

const serial = new SerialProvClient();

function randBytes(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return a;
}

function appendLog(line) {
  const wrap = document.getElementById('techLogWrap');
  const pre = document.getElementById('techLogPre');
  if (!wrap || !pre) return;
  wrap.classList.remove('hidden');
  pre.textContent += `${line}\n`;
  pre.scrollTop = pre.scrollHeight;
}

function stopPairLoops() {
  clearInterval(pairTimer);
  pairTimer = null;
  clearTimeout(pairPollTimeout);
  pairPollTimeout = null;
  inPairingSession = false;
}

function resetStep3Display() {
  const nameEl = document.getElementById('showBleName');
  const pinEl = document.getElementById('showBlePin');
  const hintEl = document.getElementById('pairHint');
  const errEl = document.getElementById('step3Err');
  if (nameEl) nameEl.textContent = committedSession?.bleName || helloState?.ble_name || 'KeyPad-Unlocker';
  if (pinEl) {
    if (committedSession?.blePin) {
      pinEl.textContent = `${committedSession.blePin.slice(0, 3)} ${committedSession.blePin.slice(3)}`;
    } else {
      pinEl.textContent = '••• •••';
    }
  }
  if (hintEl) {
    if (committedSession?.blePin) {
      hintEl.textContent = lang === 'zh-CN'
        ? '点击下方按钮开启 60 秒配对窗口'
        : 'Click below to open a 60-second pairing window';
    } else {
      hintEl.textContent = lang === 'zh-CN'
        ? '回访已配网设备：原有 6 位配对码只写不可读，请在手机输入原有配对码（或回第 2 步重新设置）。'
        : 'Revisiting provisioned board: existing 6-digit PIN is write-only — use your original PIN or reconfigure in Step 2.';
    }
  }
  errEl?.classList.add('hidden');
}

function invalidateConnectionSession() {
  connectionEpoch++;
  clearTimeout(stepAdvanceTimer);
  stepAdvanceTimer = null;
  stopPairLoops();
  helloState = null;
  committedSession = null;
  finalBundle = null;
  resetStep3Display();
  renderBundleOutput();
  updateSerialBar();
}

function scrubSecretInputs() {
  for (const id of ['inP1', 'inP2', 'inWpass']) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }
}

function syncStep4Availability() {
  const hasBundle = Boolean(finalBundle);
  const nav4 = document.getElementById('nav4');
  const skipBtn = document.getElementById('skipPairBtn');
  const copyBtn = document.getElementById('copyBundleBtn');
  if (nav4) nav4.disabled = !hasBundle;
  if (skipBtn) skipBtn.disabled = !hasBundle;
  if (copyBtn) copyBtn.disabled = !hasBundle || !committedSession?.httpsReady;
}

function renderBundleOutput() {
  const outPre = document.getElementById('bundleOutPre');
  const cidrPre = document.getElementById('cidrOutPre');
  if (!finalBundle || !committedSession) {
    if (outPre) outPre.textContent = '';
    if (cidrPre) cidrPre.textContent = '';
    syncStep4Availability();
    return;
  }
  if (outPre) outPre.textContent = JSON.stringify(finalBundle, null, 2);
  if (cidrPre) {
    if (committedSession.httpsReady && committedSession.ip) {
      cidrPre.textContent = `IOSBK_AUTOAUTH_ALLOW_CIDRS=${committedSession.ip}/32`;
    } else {
      cidrPre.textContent = lang === 'zh-CN'
        ? '# 开发板尚未获取到局域网 IP / HTTPS 就绪，请点顶部「重新读取状态」确认联网后再导入'
        : '# Board has not acquired LAN IP / HTTPS readiness yet — click Refresh Status above once connected.';
    }
  }
  syncStep4Availability();
}

function setStep(step) {
  if (step === 4 && !finalBundle) {
    showToast(
      lang === 'zh-CN'
        ? '请先在第 2 步写入配置后再查看生成的 Pairing Bundle'
        : 'Complete Step 2 first to generate a Pairing Bundle'
    );
    return;
  }
  if (step !== 3) {
    stopPairLoops();
  }
  curStep = step;
  for (const s of [2, 3, 4]) {
    document.getElementById(`step${s}`)?.classList.toggle('hidden', s !== step);
    const nav = document.getElementById(`nav${s}`);
    if (nav) {
      nav.classList.toggle('active', s === step);
      nav.classList.toggle('done', s < step);
    }
  }
  if (step === 3) {
    /* Show committed session's name/PIN when available; on revisit, show board's reported name & never invent a fake PIN. */
    resetStep3Display();
  }
  if (step === 4) {
    renderBundleOutput();
  }
  syncStep4Availability();
}

function setWriteProgress(pct, label) {
  const wrap = document.getElementById('writeProgWrap');
  const fill = document.getElementById('writeFill');
  const pctEl = document.getElementById('writePct');
  const lblEl = document.getElementById('writeLabel');
  wrap?.classList.remove('hidden');
  if (fill) fill.style.width = `${pct}%`;
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (lblEl) lblEl.textContent = label;
}

function showStep2Error(msg) {
  const box = document.getElementById('step2Err');
  if (!box) return;
  box.textContent = msg;
  box.classList.remove('hidden');
}

function updateSerialBar() {
  const dot = document.getElementById('serialDot');
  const txt = document.getElementById('serialStatusText');
  const gateWarn = document.getElementById('gateClosedWarn');

  if (!serial.isConnected()) {
    dot?.classList.add('is-error');
    if (txt) {
      txt.textContent = lang === 'zh-CN' ? '尚未连接开发板 USB 串口' : 'Board USB Serial not connected';
    }
    gateWarn?.classList.add('hidden');
    return;
  }

  dot?.classList.remove('is-error');
  if (helloState) {
    const chip = (helloState.chip || 'esp32').toUpperCase();
    const fw = helloState.firmware_version || '1.0.0';
    const enc = helloState.nvs_hmac_encrypted
      ? (lang === 'zh-CN' ? '硬件加密已开' : 'HW NVS Enc ON')
      : (lang === 'zh-CN' ? '未烧录 eFuse' : 'eFuse not burned');
    const heapKB = helloState.free_heap ? `${Math.round(helloState.free_heap / 1024)}KB` : '-';
    const faultTag = helloState.nvs_fault
      ? (lang === 'zh-CN' ? ' · NVS 异常（需恢复出厂）' : ' · NVS FAULT')
      : '';
    if (txt) {
      txt.textContent = `${chip} v${fw} · ${enc} · Heap ${heapKB}${faultTag}`;
    }
    gateWarn?.classList.toggle('hidden', Boolean(helloState.serial_gate_open));
  } else if (txt) {
    txt.textContent = lang === 'zh-CN' ? 'USB 已连接，等待握手…' : 'USB connected, handshaking…';
  }
}

async function refreshHello(allowAutoReset = true, expectedEpoch = connectionEpoch) {
  if (!serial.isConnected() || expectedEpoch !== connectionEpoch) return null;
  try {
    const res = await serial.sendCommand('sys.hello', {}, 4000);
    if (expectedEpoch !== connectionEpoch) return null;
    helloState = res;
    /* Keep committedSession strictly synced to the SAME board (verify SPKI + device_id_hash). */
    if (committedSession && committedSession.epoch === expectedEpoch) {
      const sameBoard =
        helloState.spki_sha256 === committedSession.spki &&
        helloState.device_id_hash === committedSession.deviceIdHash;
      if (!sameBoard) {
        committedSession = null;
        finalBundle = null;
        renderBundleOutput();
      } else {
        const nowReady = Boolean(helloState.wifi_connected && helloState.ip && helloState.https_ready);
        const ipChanged = nowReady && helloState.ip !== committedSession.ip;
        const readyChanged = nowReady !== committedSession.httpsReady;
        if (ipChanged || readyChanged) {
          committedSession.ip = nowReady ? helloState.ip : '';
          committedSession.httpsReady = nowReady;
          finalBundle = buildPairingBundle({
            receiver: committedSession.receiver,
            ip: nowReady ? helloState.ip : '<BOARD_LAN_IP>',
            port: 8443,
            spkiSha256: committedSession.spki,
            deviceIdHash: committedSession.deviceIdHash,
            keyId: 'k1',
            passcodeMode: committedSession.passcodeMode,
            shareB_b64: committedSession.shareB_b64,
            hmacSecret: committedSession.hmacSecret,
          });
          renderBundleOutput();
        }
      }
    }
    if (curStep === 3 && !committedSession) {
      resetStep3Display();
    }
    updateSerialBar();
    appendLog(`[sys.hello] chip=${helloState.chip} fw=${helloState.firmware_version} prov=${helloState.provisioned} hmac=${helloState.nvs_hmac_encrypted} fault=${helloState.nvs_fault} gate=${helloState.serial_gate_open} https=${helloState.https_ready} heap=${helloState.free_heap}`);
    return helloState;
  } catch (err) {
    if (expectedEpoch !== connectionEpoch) return null;
    if (allowAutoReset && serial.isConnected()) {
      appendLog('[sys.hello] No reply yet — pulsing RTS reset to exit bootloader/stub mode…');
      try {
        await serial.hardReset();
        if (expectedEpoch !== connectionEpoch) return null;
        return await refreshHello(false, expectedEpoch);
      } catch (err2) {
        appendLog(`[sys.hello ERR] ${err2.message}`);
      }
    } else {
      appendLog(`[sys.hello ERR] ${err.message}`);
    }
    /* Clear stale state on failed handshake instead of keeping outdated status. */
    if (expectedEpoch === connectionEpoch) {
      helloState = null;
      updateSerialBar();
    }
    return null;
  }
}

function rollPin() {
  const el = document.getElementById('inBlePin');
  if (!el) return;
  let pin = '';
  do {
    const v = new Uint32Array(1);
    crypto.getRandomValues(v);
    pin = String(v[0] % 1000000).padStart(6, '0');
  } while (!validateBlePasskey(pin));
  el.value = pin;
}

function confirmEfuseDialog() {
  return new Promise((resolve) => {
    const modal = document.getElementById('efuseModal');
    const okBtn = document.getElementById('efuseConfirmOk');
    const cancelBtn = document.getElementById('efuseConfirmCancel');
    if (!modal || !okBtn || !cancelBtn) {
      resolve(false);
      return;
    }
    const cleanup = (ans) => {
      modal.classList.add('hidden');
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onCancel);
      resolve(ans);
    };
    const onOk = () => cleanup(true);
    const onCancel = () => cleanup(false);
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onCancel);
    modal.classList.remove('hidden');
  });
}

/* Wait for BOTH Wi-Fi IP AND HTTPS server readiness bound to the active connection epoch. */
async function waitForWifiAndHttps(timeoutMs = 25000, expectedEpoch = connectionEpoch) {
  return new Promise((resolve) => {
    let settled = false;
    let pollTimer = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      unsub();
      unsubDisc();
      clearTimeout(pollTimer);
      clearTimeout(hardTimer);
      resolve(result);
    };

    const unsubDisc = serial.onDisconnect(() => {
      finish({ ip: '', httpsReady: false, aborted: true });
    });

    const unsub = serial.onEvent((ev, data) => {
      if (expectedEpoch !== connectionEpoch) {
        finish({ ip: '', httpsReady: false, aborted: true });
        return;
      }
      if (ev === 'wifi.state' && data && data.connected && data.ip && data.https_ready) {
        appendLog(`[wifi.state] connected ip=${data.ip} https_ready=true`);
        finish({ ip: data.ip, httpsReady: true, aborted: false });
      }
    });

    const pollOnce = async () => {
      if (settled) return;
      if (expectedEpoch !== connectionEpoch || !serial.isConnected()) {
        finish({ ip: '', httpsReady: false, aborted: true });
        return;
      }
      const h = await refreshHello(false, expectedEpoch);
      if (settled || expectedEpoch !== connectionEpoch) {
        finish({ ip: '', httpsReady: false, aborted: true });
        return;
      }
      if (h && h.wifi_connected && h.ip && h.https_ready) {
        finish({ ip: h.ip, httpsReady: true, aborted: false });
        return;
      }
      if (!settled && serial.isConnected() && expectedEpoch === connectionEpoch) {
        pollTimer = setTimeout(pollOnce, 2000);
      } else if (!settled) {
        finish({ ip: '', httpsReady: false, aborted: true });
      }
    };

    pollTimer = setTimeout(pollOnce, 2000);
    const hardTimer = setTimeout(() => finish({ ip: '', httpsReady: false, aborted: false }), timeoutMs);
  });
}

async function writeToBoard() {
  document.getElementById('step2Err')?.classList.add('hidden');

  if (!serial.isConnected()) {
    try {
      invalidateConnectionSession();
      await serial.requestAndConnect();
      await refreshHello(true, connectionEpoch);
    } catch (err) {
      showStep2Error(err.message || String(err));
      return;
    }
  }

  const myEpoch = connectionEpoch;
  if (!helloState) {
    await refreshHello(true, myEpoch);
  }
  if (myEpoch !== connectionEpoch) return;
  if (!helloState) {
    showStep2Error(
      lang === 'zh-CN'
        ? '未收到开发板 sys.hello 响应，请检查 USB 线或点按一次开发板 RST 后重试。'
        : 'No sys.hello reply from board — check USB cable or tap board RST and retry.'
    );
    return;
  }

  if (helloState.nvs_fault) {
    showStep2Error(
      lang === 'zh-CN'
        ? '检测到开发板 NVS 存储挂载异常，已拒绝写入以防覆盖现场。请先长按实体 BOOT 键 ≥ 10 秒执行恢复出厂（保留已有硬件加密槽），重启后再重新配网。'
        : 'Board reported an NVS mount fault — refusing to overwrite automatically. Hold the physical BOOT button for >= 10s to factory wipe (existing eFuse slot is preserved), then reconnect.'
    );
    return;
  }

  if (helloState && !helloState.serial_gate_open) {
    showStep2Error(
      lang === 'zh-CN'
        ? '串口写入门禁已关闭：请先长按开发板实体 BOOT 键 2.5–5.9 秒（看到 LED 切为 4Hz 均匀快闪即松手）开启 120 秒写入窗口。'
        : 'Serial write gate is closed: hold physical BOOT button for 2.5–5.9s (release when LED blinks 4Hz) first.'
    );
    return;
  }

  const hash = document.getElementById('inHash')?.value.trim() || '';
  /* Preserve exact SSID bytes without trimming intentional spaces; validate UTF-8 byte length. */
  const ssid = document.getElementById('inSsid')?.value || '';
  const wpass = document.getElementById('inWpass')?.value || '';
  const mode = document.getElementById('inMode')?.value || 'numeric_6';
  const p1 = document.getElementById('inP1')?.value || '';
  const p2 = document.getElementById('inP2')?.value || '';
  const bleName = document.getElementById('inBleName')?.value.trim() || '';
  const blePin = document.getElementById('inBlePin')?.value.trim() || '';
  const wantHwEnc = Boolean(document.getElementById('chkHwEnc')?.checked);

  if (!validateDeviceIdHash(hash)) {
    showStep2Error(lang === 'zh-CN' ? '设备码格式不正确（应为 sha256:<64位小写十六进制>）。' : 'Invalid device_id_hash format.');
    return;
  }
  const ssidBytes = utf8ByteLen(ssid);
  if (ssidBytes < 1 || ssidBytes > 32) {
    showStep2Error(lang === 'zh-CN' ? '请填写 1–32 字节（UTF-8）的 2.4G Wi-Fi 名称。' : 'Wi-Fi SSID must be 1–32 UTF-8 bytes.');
    return;
  }
  if (utf8ByteLen(wpass) > 64) {
    showStep2Error(lang === 'zh-CN' ? 'Wi-Fi 密码不能超过 64 字节（UTF-8）。' : 'Wi-Fi password must be <= 64 UTF-8 bytes.');
    return;
  }
  if (p1 !== p2) {
    showStep2Error(lang === 'zh-CN' ? '两次输入的锁屏密码不一致。' : 'Passcodes do not match.');
    return;
  }
  if (!validatePasscode(p1, mode)) {
    showStep2Error(lang === 'zh-CN' ? '锁屏密码与所选密码类型不符。' : 'Passcode does not match selected type.');
    return;
  }
  const bleNameBytes = utf8ByteLen(bleName);
  if (bleNameBytes < 1 || bleNameBytes > 29) {
    showStep2Error(lang === 'zh-CN' ? '蓝牙名称需在 1–29 字节（UTF-8）以内，以确保广播包完整显示。' : 'Bluetooth name must be 1–29 UTF-8 bytes to fit BLE scan response.');
    return;
  }
  if (!validateBlePasskey(blePin)) {
    showStep2Error(lang === 'zh-CN' ? '请使用非简单组合的 6 位数字蓝牙配对码。' : 'Use a non-trivial 6-digit Bluetooth PIN.');
    return;
  }

  const btn = document.getElementById('writeBtn');
  btn.disabled = true;

  const shareA = randBytes(32);
  const shareB = randBytes(32);
  const salt = randBytes(32);
  const nonce = randBytes(12);
  const kHmac = randBytes(32);

  try {
    const receiver = helloState?.receiver || 'esp32c3-ble-hid';

    /* 1. Optional eFuse HMAC_UP hardware NVS encryption (explicit irreversible confirm!) */
    if (wantHwEnc) {
      let doBurn = Boolean(helloState?.nvs_hmac_encrypted);
      if (!doBurn) {
        doBurn = await confirmEfuseDialog();
      }
      if (myEpoch !== connectionEpoch) return;
      if (doBurn) {
        setWriteProgress(18, lang === 'zh-CN' ? '初始化芯片硬件 NVS 加密…' : 'Initializing hardware NVS encryption…');
        const hres = await serial.sendCommand('sec.init_nvs_hmac', { confirm_burn: true }, 10000);
        if (myEpoch !== connectionEpoch) return;
        appendLog(`[sec.init_nvs_hmac] already_enabled=${hres.already_enabled} block=${hres.efuse_block}`);
      } else {
        appendLog('[sec.init_nvs_hmac] skipped by user');
      }
    }

    /* 2. On-chip ECDSA P-256 TLS cert + SPKI SHA-256 export */
    setWriteProgress(38, lang === 'zh-CN' ? '片上生成 ECDSA P-256 证书…' : 'Generating on-chip ECDSA P-256 cert…');
    const tlsRes = await serial.sendCommand('tls.ensure_cert', { force_regen: false }, 15000);
    if (myEpoch !== connectionEpoch) return;
    const spki = tlsRes.spki_sha256;
    appendLog(`[tls.ensure_cert] spki=${spki} regen=${tlsRes.regenerated}`);

    /* 3. Local WebCrypto 64B Split-Knowledge encryption (splits 64B ct + 16B tag) */
    setWriteProgress(55, lang === 'zh-CN' ? '浏览器本地拆钥加密并写入 USB…' : 'Splitting passcode locally & writing USB…');
    const sealed = await splitAndSealPasscode({
      passcode: p1,
      deviceIdHash: hash,
      passcodeMode: mode,
      keyId: 'k1',
      shareA,
      shareB,
      salt,
      nonce,
    });
    if (myEpoch !== connectionEpoch) return;
    const hmacSecret = `whsec_${bytesToBase64(kHmac)}`;

    /* 4. Non-blocking provision.apply (<300ms) */
    const provRes = await serial.sendCommand('provision.apply', {
      wifi_ssid: ssid,
      wifi_pass: wpass,
      device_id_hash: hash,
      key_id: 'k1',
      passcode_mode: mode,
      share_a_b64: sealed.share_a_b64,
      salt_b64: sealed.salt_b64,
      nonce_b64: sealed.nonce_b64,
      ciphertext_b64: sealed.ciphertext_b64,
      tag_b64: sealed.tag_b64,
      hmac_secret: hmacSecret,
      ble_name: bleName,
      ble_passkey: blePin,
    }, 8000);
    if (myEpoch !== connectionEpoch) return;
    appendLog(`[provision.apply] committed=${provRes.committed} wifi_connecting=${provRes.wifi_connecting}`);

    /* Scrub DOM inputs immediately after writing to USB! */
    scrubSecretInputs();

    /* 5. Wait for async wifi.state (BOTH IP and https_ready) bound to this connection epoch */
    setWriteProgress(78, lang === 'zh-CN' ? '等待开发板连接 Wi-Fi 并启动 HTTPS…' : 'Waiting for board Wi-Fi & HTTPS…');
    const net = await waitForWifiAndHttps(25000, myEpoch);
    if (myEpoch !== connectionEpoch || net.aborted) return;

    committedSession = {
      epoch: myEpoch,
      bleName,
      blePin,
      spki,
      deviceIdHash: hash,
      passcodeMode: mode,
      shareB_b64: sealed.share_b_b64,
      hmacSecret,
      receiver,
      ip: net.ip,
      httpsReady: net.httpsReady,
    };

    finalBundle = buildPairingBundle({
      receiver,
      ip: net.ip || '<BOARD_LAN_IP>',
      port: 8443,
      spkiSha256: spki,
      deviceIdHash: hash,
      keyId: 'k1',
      passcodeMode: mode,
      shareB_b64: sealed.share_b_b64,
      hmacSecret,
    });
    renderBundleOutput();

    if (net.httpsReady && net.ip) {
      setWriteProgress(100, lang === 'zh-CN' ? '写入完成，Wi-Fi 与 HTTPS 已就绪！' : 'Written! Wi-Fi & HTTPS ready.');
      showToast(lang === 'zh-CN' ? '配置已写入且联网就绪，接下来配对蓝牙' : 'Written & online — pair Bluetooth next');
    } else {
      setWriteProgress(92, lang === 'zh-CN' ? '已写入开发板，但尚未确认 Wi-Fi/HTTPS 就绪（可在配对后点「重新读取状态」刷新 IP）' : 'Written to board, awaiting Wi-Fi/HTTPS (click Refresh Status once connected).');
      showToast(lang === 'zh-CN' ? '配置已写入；请确认 2.4G Wi-Fi 是否连通' : 'Written to board — verify 2.4G Wi-Fi connection');
    }
    clearTimeout(stepAdvanceTimer);
    stepAdvanceTimer = setTimeout(() => {
      if (myEpoch === connectionEpoch) setStep(3);
    }, 500);
  } catch (err) {
    if (myEpoch !== connectionEpoch) return;
    appendLog(`[ERR] ${err.message || err}`);
    showStep2Error(err.message || String(err));
  } finally {
    shareA.fill(0);
    shareB.fill(0);
    salt.fill(0);
    nonce.fill(0);
    kHmac.fill(0);
    /* Always clear sensitive password inputs even when write fails. */
    scrubSecretInputs();
    btn.disabled = false;
  }
}

async function openPairWindow() {
  stopPairLoops();
  const myEpoch = connectionEpoch;
  const hint = document.getElementById('pairHint');
  const errBox = document.getElementById('step3Err');
  errBox?.classList.add('hidden');
  try {
    const res = await serial.sendCommand('ble.pair_window', { duration_sec: 60 }, 8000);
    if (myEpoch !== connectionEpoch) return;
    inPairingSession = true;
    let sec = Number(res.duration_sec || 60);
    if (hint) {
      hint.textContent = lang === 'zh-CN'
        ? `配对窗口已开启，请在 ${sec} 秒内于 iPhone 上完成连接并输入 6 位配对码…`
        : `Pairing window open (${sec}s remaining) — connect on iPhone…`;
    }
    pairTimer = setInterval(() => {
      if (myEpoch !== connectionEpoch) {
        stopPairLoops();
        return;
      }
      sec--;
      if (sec <= 0) {
        stopPairLoops();
        if (hint) {
          hint.textContent = lang === 'zh-CN'
            ? '配对窗口已超时，可点击下方按钮重新开启'
            : 'Pairing window timed out — click below to retry';
        }
      } else if (hint) {
        hint.textContent = lang === 'zh-CN'
          ? `配对窗口已开启，剩余 ${sec} 秒…`
          : `Pairing window open (${sec}s remaining)…`;
      }
    }, 1000);

    /* Serialized non-overlapping 2s sys.hello fallback poll for hid_subscribed:true */
    const pollPairOnce = async () => {
      if (!inPairingSession || !serial.isConnected() || myEpoch !== connectionEpoch) return;
      const h = await refreshHello(false, myEpoch);
      if (!inPairingSession || myEpoch !== connectionEpoch) return;
      if (h && h.ble_bonded && h.ble_encrypted && h.hid_subscribed) {
        onBleBonded();
        return;
      }
      pairPollTimeout = setTimeout(pollPairOnce, 2000);
    };
    pairPollTimeout = setTimeout(pollPairOnce, 2000);
  } catch (err) {
    if (myEpoch !== connectionEpoch) return;
    let msg = err.message || String(err);
    if (err.code === 'serial_gate_closed') {
      msg = lang === 'zh-CN'
        ? '串口写入门禁已关闭：请长按开发板实体 BOOT 键 2.5–5.9 秒（看到 LED 切为 4Hz 均匀快闪即松手）开启 120 秒写入窗口，再重新点击「开启 60 秒配对窗口」。'
        : 'Serial write gate is closed: hold physical BOOT button for 2.5–5.9s (release when LED blinks 4Hz) to open a 120s write window, then click Open 60s Pairing Window again.';
    }
    if (errBox) {
      errBox.textContent = msg;
      errBox.classList.remove('hidden');
    }
    if (hint) hint.textContent = msg;
    appendLog(`[ble.pair_window ERR] ${msg}`);
  }
}

function onBleBonded() {
  stopPairLoops();
  showToast(lang === 'zh-CN' ? '蓝牙配对并加密订阅成功！' : 'Bluetooth paired & HID subscribed!');
  if (finalBundle) {
    setStep(4);
  } else {
    const hint = document.getElementById('pairHint');
    if (hint) {
      hint.textContent = lang === 'zh-CN'
        ? '蓝牙重配已完成！原有 iosbackup 配置继续有效，现在可以拔掉 USB。'
        : 'Bluetooth re-pairing complete! Existing iosbackup config remains valid.';
    }
  }
}

async function copyFinalBundle() {
  if (!finalBundle || !committedSession?.httpsReady) {
    showToast(
      lang === 'zh-CN'
        ? '开发板尚未联网就绪，请先点击顶部「重新读取状态」获取到局域网 IP 后再复制'
        : 'Board is not online yet — click Refresh Status once Wi-Fi & HTTPS are ready'
    );
    return;
  }
  const text = JSON.stringify(finalBundle, null, 2);
  try {
    await navigator.clipboard.writeText(text);
    showToast(lang === 'zh-CN' ? '配对配置已复制到剪贴板' : 'Pairing config copied to clipboard');
  } catch (_) {
    const pre = document.getElementById('bundleOutPre');
    if (pre) {
      const range = document.createRange();
      range.selectNodeContents(pre);
      const sel = window.getSelection();
      sel?.removeAllRanges();
      sel?.addRange(range);
      document.execCommand('copy');
      showToast(lang === 'zh-CN' ? '配对配置已复制' : 'Pairing config copied');
    }
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  applyTranslations(lang);
  wireTopbarControls((nextLang) => {
    lang = nextLang;
    applyTranslations(lang);
    updateSerialBar();
    renderBundleOutput();
  });

  if (!('serial' in navigator)) {
    document.getElementById('browserWarn')?.classList.remove('hidden');
  }

  /* Reset UI & clear timers/session cleanly on unexpected USB unplug/EOF. */
  serial.onDisconnect(() => {
    invalidateConnectionSession();
    appendLog('[serial] USB disconnected');
  });

  serial.onEvent((ev, data) => {
    appendLog(`[event:${ev}] ${JSON.stringify(data)}`);
    /* Only navigate on ble.bonded during an active Step 3 pairing session. */
    if (ev === 'ble.bonded' && data.hid_subscribed && inPairingSession && curStep === 3) {
      onBleBonded();
    } else if (ev === 'ble.pair_timeout' && inPairingSession) {
      stopPairLoops();
      const hint = document.getElementById('pairHint');
      if (hint) {
        hint.textContent = lang === 'zh-CN' ? '配对超时，可重新点击开启配对窗口' : 'Pairing timed out — click to retry';
      }
    }
  });

  document.getElementById('connectSerialBtn')?.addEventListener('click', async () => {
    try {
      invalidateConnectionSession();
      await serial.requestAndConnect();
      await refreshHello(true, connectionEpoch);
      showToast(lang === 'zh-CN' ? '已连接开发板 USB 串口' : 'Connected to board USB Serial');
    } catch (err) {
      showToast(err.message || String(err));
    }
  });
  document.getElementById('refreshHelloBtn')?.addEventListener('click', () => refreshHello(true, connectionEpoch));
  document.getElementById('rollPinBtn')?.addEventListener('click', rollPin);
  document.getElementById('inMode')?.addEventListener('change', () => {
    const m = document.getElementById('inMode')?.value;
    document.getElementById('enterTip')?.classList.toggle('hidden', m === 'numeric_6' || m === 'numeric_4');
  });
  document.getElementById('writeBtn')?.addEventListener('click', writeToBoard);
  document.getElementById('pairBtn')?.addEventListener('click', openPairWindow);
  document.getElementById('skipPairBtn')?.addEventListener('click', () => setStep(4));
  document.getElementById('backTo2Btn')?.addEventListener('click', () => setStep(2));
  document.getElementById('copyBundleBtn')?.addEventListener('click', copyFinalBundle);

  document.getElementById('nav2')?.addEventListener('click', () => setStep(2));
  document.getElementById('nav3')?.addEventListener('click', () => setStep(3));
  document.getElementById('nav4')?.addEventListener('click', () => setStep(4));

  rollPin();
  setStep(2);
  updateSerialBar();
  syncStep4Availability();

  /* Try automatic reconnect ONLY when exactly 1 authorized port exists (3x800ms) */
  if (await serial.tryAutoReconnect()) {
    await refreshHello();
  }
});

window.addEventListener('pagehide', () => {
  stopPairLoops();
  scrubSecretInputs();
  void serial.disconnect(false);
});
