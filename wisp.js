const WebSocket = require("ws");
const { Duplex } = require("node:stream");
const { performance } = require("node:perf_hooks");

const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const PROBE_TIMEOUT_MS = 6000;
const MAX_FAILURES = 8;

function normalizeEndpoint(value) {
  try {
    const url = new URL(value.trim());
    if (url.protocol !== "wss:" || url.username || url.password || url.search || url.hash) return null;
    if (!url.pathname.endsWith("/")) url.pathname += "/";
    return url.toString();
  } catch {
    return null;
  }
}

function packet(type, streamId, payload = Buffer.alloc(0)) {
  const out = Buffer.allocUnsafe(5 + payload.length);
  out.writeUInt8(type, 0);
  out.writeUInt32LE(streamId, 1);
  payload.copy(out, 5);
  return out;
}

function readUint32LE(buffer) {
  return buffer.length >= 4 ? buffer.readUInt32LE(0) : 0;
}

class WispConnection {
  constructor(endpoint, authToken) {
    this.endpoint = endpoint;
    this.authToken = authToken;
    this.ws = null;
    this.connectPromise = null;
    this.maxBufferSize = 0;
    this.handshakeReady = false;
    this.nextStreamId = 1;
    this.streams = new Map();
  }

  async connect() {
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.handshakeReady) return;
    if (this.connectPromise) return this.connectPromise;
    this.connectPromise = new Promise((resolve, reject) => {
      const ws = new WebSocket(this.endpoint, {
        handshakeTimeout: PROBE_TIMEOUT_MS,
        maxPayload: 16 * 1024 * 1024,
        headers: this.authToken ? { Authorization: `Bearer ${this.authToken}` } : {}
      });
      this.ws = ws;
      let settled = false;
      const timer = setTimeout(() => finish(new Error("Wisp handshake timed out.")), PROBE_TIMEOUT_MS);
      const finish = error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) {
          try { ws.terminate(); } catch {}
          this.ws = null;
          reject(error);
        } else resolve();
      };
      ws.on("message", data => {
        const msg = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (msg.length < 5) return;
        const type = msg.readUInt8(0);
        const id = msg.readUInt32LE(1);
        const payload = msg.subarray(5);
        if (type === 3 && id === 0) {
          this.maxBufferSize = readUint32LE(payload);
          this.handshakeReady = true;
          finish();
          return;
        }
        const stream = this.streams.get(id);
        if (!stream) return;
        if (type === 2) stream._receive(payload);
        else if (type === 3) stream._continue(readUint32LE(payload));
        else if (type === 4) stream._remoteClose(payload[0] ?? 0);
      });
      ws.on("error", error => finish(error));
      ws.on("close", () => {
        this.maxBufferSize = 0;
        this.handshakeReady = false;
        for (const stream of this.streams.values()) stream.destroy(new Error("Wisp connection closed."));
        this.streams.clear();
        finish(new Error("Wisp connection closed during handshake."));
      });
    }).finally(() => { this.connectPromise = null; });
    return this.connectPromise;
  }

  async openTunnel(host, port) {
    await this.connect();
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) throw new Error("Wisp connection is not open.");
    const id = this.nextStreamId++;
    const stream = new WispTunnel(this, id, this.maxBufferSize);
    this.streams.set(id, stream);
    const hostname = Buffer.from(host, "utf8");
    const payload = Buffer.allocUnsafe(3 + hostname.length);
    payload.writeUInt8(1, 0); // TCP stream
    payload.writeUInt16LE(port, 1);
    hostname.copy(payload, 3);
    this.ws.send(packet(1, id, payload));
    return stream;
  }

  sendData(id, data) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) throw new Error("Wisp socket is unavailable.");
    this.ws.send(packet(2, id, data));
  }

  closeStream(id, code = 1) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(packet(4, id, Buffer.from([code])));
    this.streams.delete(id);
  }
}

class WispTunnel extends Duplex {
  constructor(connection, id, initialWindow) {
    super({ readableHighWaterMark: 64 * 1024, writableHighWaterMark: 64 * 1024 });
    this.connection = connection;
    this.id = id;
    this.window = initialWindow;
    this.pending = [];
    this.pendingBytes = 0;
    this.maxPendingBytes = 8 * 1024 * 1024;
    this.remoteEnded = false;
    this.connecting = false;
  }

  _read() {}

  // Socket-like compatibility used by Node HTTP/TLS clients.
  setNoDelay() { return this; }
  setKeepAlive() { return this; }
  setTimeout(milliseconds, callback) {
    if (callback) this.once("timeout", callback);
    if (milliseconds > 0) {
      this._socketTimeout = setTimeout(() => this.emit("timeout"), milliseconds);
      this._socketTimeout.unref?.();
    }
    return this;
  }
  ref() { return this; }
  unref() { return this; }
  address() { return {}; }

  _write(chunk, _encoding, callback) {
    const data = Buffer.from(chunk);
    if (this.pendingBytes + data.length > this.maxPendingBytes) {
      callback(new Error("Wisp send queue exceeded its safety limit."));
      return;
    }
    this.pending.push({ data, callback });
    this.pendingBytes += data.length;
    this._flush();
  }

  _flush() {
    while (this.window > 0 && this.pending.length && !this.destroyed) {
      const item = this.pending.shift();
      const part = item.data.subarray(0, 16 * 1024);
      const rest = item.data.subarray(part.length);
      try {
        this.connection.sendData(this.id, part);
        this.window--;
        this.pendingBytes -= part.length;
        if (rest.length) this.pending.unshift({ data: rest, callback: item.callback });
        else item.callback();
      } catch (error) {
        item.callback(error);
        this.destroy(error);
        return;
      }
    }
  }

  _continue(amount) {
    this.window = Math.max(0, Math.min(65536, amount));
    this._flush();
  }

  _receive(data) {
    if (!this.destroyed && !this.push(Buffer.from(data))) {
      // Node's readable backpressure will pause consumption until _read is called.
    }
  }

  _remoteClose() {
    if (!this.remoteEnded) {
      this.remoteEnded = true;
      this.push(null);
    }
  }

  _final(callback) {
    try { this.connection.closeStream(this.id, 1); callback(); }
    catch (error) { callback(error); }
  }

  _destroy(error, callback) {
    if (this.connection.streams.has(this.id)) {
      try { this.connection.closeStream(this.id, 1); } catch {}
    }
    if (this._socketTimeout) clearTimeout(this._socketTimeout);
    for (const item of this.pending.splice(0)) item.callback(error || new Error("Wisp stream closed."));
    callback(error);
  }
}

class WispEndpointManager {
  constructor(endpointStrings, authToken = "") {
    this.authToken = authToken;
    this.endpoints = [...new Set(endpointStrings.flatMap(value => value.split(/[\s,;]+/)).map(normalizeEndpoint).filter(Boolean))];
    this.current = null;
    this.connections = new Map();
    this.failures = new Map();
    this.lastSelectedAt = 0;
  }

  get configured() { return this.endpoints.length > 0; }

  async probe(endpoint) {
    const start = performance.now();
    return new Promise((resolve, reject) => {
      let done = false;
      let ws;
      const timer = setTimeout(() => finish(new Error("Wisp probe timed out.")), PROBE_TIMEOUT_MS);
      const finish = error => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try { ws?.close(); } catch {}
        error ? reject(error) : resolve(performance.now() - start);
      };
      try { ws = new WebSocket(endpoint, {
        handshakeTimeout: PROBE_TIMEOUT_MS,
        maxPayload: 1024 * 1024,
        headers: this.authToken ? { Authorization: `Bearer ${this.authToken}` } : {}
      }); }
      catch (error) { finish(error); return; }
      ws.on("message", data => {
        const msg = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (msg.length >= 5 && msg.readUInt8(0) === 3 && msg.readUInt32LE(1) === 0) finish();
      });
      ws.on("error", finish);
      ws.on("close", () => finish(new Error("Wisp endpoint closed.")));
    });
  }

  isCoolingDown(endpoint) {
    const item = this.failures.get(endpoint);
    if (!item) return false;
    if (item.retryAt > Date.now()) return true;
    this.failures.delete(endpoint);
    return false;
  }

  markFailure(endpoint) {
    const failures = Math.min((this.failures.get(endpoint)?.count || 0) + 1, MAX_FAILURES);
    const delay = Math.min(30_000 * (4 ** (failures - 1)), 30 * 60_000);
    this.failures.set(endpoint, { count: failures, retryAt: Date.now() + delay });
    this.connections.delete(endpoint);
    if (this.current === endpoint) this.current = null;
  }

  async select(forceRace = false) {
    if (!this.configured) return null;
    if (!forceRace && this.current && Date.now() - this.lastSelectedAt < CACHE_TTL_MS && !this.isCoolingDown(this.current)) return this.current;
    let candidates = this.endpoints.filter(endpoint => !this.isCoolingDown(endpoint));
    if (!candidates.length) candidates = this.endpoints;
    const results = await Promise.all(candidates.map(async endpoint => {
      try { return { endpoint, latency: await this.probe(endpoint) }; }
      catch { this.markFailure(endpoint); return null; }
    }));
    const best = results.filter(Boolean).sort((a, b) => a.latency - b.latency)[0];
    if (!best) throw new Error("No configured Wisp endpoint passed its handshake test.");
    this.current = best.endpoint;
    this.lastSelectedAt = Date.now();
    this.failures.delete(best.endpoint);
    return best.endpoint;
  }

  async openTunnel(host, port) {
    let endpoint = await this.select();
    for (let attempt = 0; attempt < Math.min(2, this.endpoints.length); attempt++) {
      try {
        let connection = this.connections.get(endpoint);
        if (!connection) {
          connection = new WispConnection(endpoint, this.authToken);
          this.connections.set(endpoint, connection);
        }
        return await connection.openTunnel(host, port);
      } catch (error) {
        this.markFailure(endpoint);
        if (attempt + 1 >= Math.min(2, this.endpoints.length)) throw error;
        endpoint = await this.select(true);
      }
    }
    throw new Error("Could not establish a Wisp tunnel.");
  }

  status() {
    return { enabled: this.configured, selected: this.current ? new URL(this.current).host : null, endpointCount: this.endpoints.length };
  }
}

module.exports = { WispEndpointManager };
