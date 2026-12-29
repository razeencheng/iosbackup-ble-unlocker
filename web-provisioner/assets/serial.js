/* Web Serial NDJSON client for proto: "iosbk-prov-v1" (7 RPCs + 4 async events + auto-reconnect + EOF cleanup) */

export class SerialProvClient {
  constructor() {
    this.port = null;
    this.reader = null;
    this.writer = null;
    this.running = false;
    this.seq = 0;
    this.pending = new Map();
    this.eventListeners = new Set();
    this.logListeners = new Set();
    this.disconnectListeners = new Set();
    this._cleanupPromise = null;
  }

  onEvent(fn) {
    this.eventListeners.add(fn);
    return () => this.eventListeners.delete(fn);
  }

  onLog(fn) {
    this.logListeners.add(fn);
    return () => this.logListeners.delete(fn);
  }

  onDisconnect(fn) {
    this.disconnectListeners.add(fn);
    return () => this.disconnectListeners.delete(fn);
  }

  isConnected() {
    return Boolean(this.port && this.running && this.writer);
  }

  /**
   * Retry getPorts() 3x800ms after flash reboot; auto-connect ONLY when ports.length === 1.
   */
  async tryAutoReconnect() {
    if (!('serial' in navigator)) return false;
    for (let i = 0; i < 3; i++) {
      const ports = await navigator.serial.getPorts();
      if (ports.length === 1) {
        await this.attachPort(ports[0]);
        return true;
      }
      if (ports.length > 1) return false;
      await new Promise((r) => setTimeout(r, 800));
    }
    return false;
  }

  async requestAndConnect() {
    if (!('serial' in navigator)) {
      throw new Error('Web Serial API is not supported in this browser');
    }
    const port = await navigator.serial.requestPort({
      filters: [
        { usbVendorId: 0x303a }, // Espressif USB-Serial/JTAG
        { usbVendorId: 0x10c4 }, // CP210x
        { usbVendorId: 0x1a86 }, // CH340/CH343
      ],
    });
    await this.attachPort(port);
  }

  async attachPort(port) {
    await this.disconnect(false);
    await port.open({ baudRate: 115200 });
    try {
      /* Ensure board is not held in reset (DTR=false, RTS=false = normal run mode on ESP32-C3/S3 USB-JTAG) */
      await port.setSignals({ dataTerminalReady: false, requestToSend: false });
    } catch (_) {}
    this.port = port;
    this.running = true;
    this.writer = port.writable.getWriter();
    this._readLoop(port);
    await new Promise((r) => setTimeout(r, 150));
  }

  async hardReset() {
    if (!this.port) return;
    await this.port.setSignals({ dataTerminalReady: false, requestToSend: true });
    await new Promise((r) => setTimeout(r, 120));
    await this.port.setSignals({ dataTerminalReady: false, requestToSend: false });
    await new Promise((r) => setTimeout(r, 1800));
  }

  _rejectAllPending(reason) {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    this.pending.clear();
  }

  async disconnect(notify = true) {
    if (this._cleanupPromise) {
      await this._cleanupPromise;
      return;
    }
    const hadPort = Boolean(this.port || this.running || this.writer || this.reader);
    this.running = false;
    this._rejectAllPending('Serial port disconnected');

    const reader = this.reader;
    const writer = this.writer;
    const port = this.port;
    this.reader = null;
    this.writer = null;
    this.port = null;

    this._cleanupPromise = (async () => {
      try {
        if (reader) await reader.cancel();
      } catch (_) {}
      try {
        if (reader) reader.releaseLock();
      } catch (_) {}
      try {
        if (writer) writer.releaseLock();
      } catch (_) {}
      try {
        if (port) await port.close();
      } catch (_) {}
    })();

    try {
      await this._cleanupPromise;
    } finally {
      this._cleanupPromise = null;
    }

    if (notify && hadPort) {
      for (const fn of this.disconnectListeners) {
        try {
          fn();
        } catch (_) {}
      }
    }
  }

  async _readLoop(expectedPort) {
    const decoder = new TextDecoder();
    let buf = '';
    try {
      this.reader = expectedPort.readable.getReader();
      while (this.running && this.port === expectedPort) {
        const { value, done } = await this.reader.read();
        if (done) break;
        if (!value) continue;
        buf += decoder.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line) continue;
          this._handleLine(line);
        }
      }
    } catch (_) {
      // Disconnected or cancelled
    } finally {
      /* Unexpected EOF/unplug MUST reject pending RPCs, release locks, and notify listeners. */
      if (this.port === expectedPort) {
        await this.disconnect(true);
      }
    }
  }

  _handleLine(line) {
    if (line.startsWith('{')) {
      try {
        const msg = JSON.parse(line);
        if (msg && msg.proto === 'iosbk-prov-v1') {
          if (msg.event) {
            for (const fn of this.eventListeners) fn(msg.event, msg.data || {});
            return;
          }
          if (msg.id && this.pending.has(msg.id)) {
            const p = this.pending.get(msg.id);
            this.pending.delete(msg.id);
            clearTimeout(p.timer);
            if (msg.ok) p.resolve(msg.data || {});
            else p.reject(Object.assign(new Error(msg.message || msg.error || 'Command failed'), { code: msg.error }));
            return;
          }
        }
      } catch (_) {
        // Ignore partial non-JSON lines
      }
    }
    for (const fn of this.logListeners) fn(line);
  }

  async sendCommand(cmd, params = {}, timeoutMs = 8000) {
    if (!this.isConnected() || !this.writer) {
      throw new Error('Serial port is not connected');
    }
    const id = `r${++this.seq}`;
    const frame = JSON.stringify({ proto: 'iosbk-prov-v1', id, cmd, params }) + '\n';
    const data = new TextEncoder().encode(frame);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for ${cmd}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.writer.write(data).catch((err) => {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(err);
      });
    });
  }
}
