'use strict';

const http = require('http');
const crypto = require('crypto');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_PAYLOAD = 2 * 1024 * 1024; // 2 MB (covers 810 KB media + AES-GCM/base64 overhead)
const ROOM_RE = /^[\w-]{16,64}$/;
const ROLES = new Set(['host', 'guest']);

function encodeFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeUInt32BE(0, 2);
    header.writeUInt32BE(len, 6);
  }
  return Buffer.concat([header, payloadBuf]);
}

class WsPeer {
  constructor(socket, onMessage, onClose) {
    this.socket = socket;
    this.onMessage = onMessage;
    this.onClose = onClose;
    this.buf = Buffer.alloc(0);
    this.fragments = [];
    this.fragOpcode = null;
    this.closed = false;
    this.alive = true;

    socket.setNoDelay(true);
    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('end', () => this._finish());
    socket.on('close', () => this._finish());
    socket.on('error', () => this._finish());
  }

  sendText(text) {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeFrame(0x1, Buffer.from(text, 'utf8')));
  }

  sendPing() {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeFrame(0x9, Buffer.alloc(0)));
  }

  sendPong(payload) {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeFrame(0xa, payload));
  }

  close(code = 1000) {
    if (this.closed) return;
    this.closed = true;
    try {
      if (!this.socket.destroyed) {
        const b = Buffer.alloc(2);
        b.writeUInt16BE(code, 0);
        this.socket.end(encodeFrame(0x8, b));
      }
    } catch (_) {
      this.socket.destroy();
    }
    this.onClose(this);
  }

  _finish() {
    if (this.closed) return;
    this.closed = true;
    if (!this.socket.destroyed) this.socket.destroy();
    this.onClose(this);
  }

  _onData(chunk) {
    this.alive = true;
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;

    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (!masked) {
        // RFC 6455 requires client-to-server frames to be masked
        this.close(1002);
        return;
      }

      if (payloadLen === 126) {
        if (this.buf.length < 4) return;
        payloadLen = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buf.length < 10) return;
        const hi = this.buf.readUInt32BE(2);
        const lo = this.buf.readUInt32BE(6);
        if (hi !== 0 || lo > MAX_PAYLOAD) {
          this.close(1009);
          return;
        }
        payloadLen = lo;
        offset = 10;
      }

      if (payloadLen > MAX_PAYLOAD) {
        this.close(1009);
        return;
      }

      const frameSize = offset + 4 + payloadLen;
      if (this.buf.length < frameSize) return;

      const mask = this.buf.subarray(offset, offset + 4);
      const payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = this.buf[offset + 4 + i] ^ mask[i & 3];
      }
      this.buf = this.buf.subarray(frameSize);

      if (opcode === 0x8) {
        this.close(1000);
        return;
      }
      if (opcode === 0x9) {
        this.sendPong(payload);
        continue;
      }
      if (opcode === 0xa) {
        this.alive = true;
        continue;
      }

      if (opcode === 0x1 || opcode === 0x2) {
        if (fin) {
          if (opcode === 0x1) this.onMessage(payload.toString('utf8'));
        } else {
          this.fragOpcode = opcode;
          this.fragments = [payload];
        }
      } else if (opcode === 0x0 && this.fragOpcode !== null) {
        this.fragments.push(payload);
        let total = 0;
        for (const f of this.fragments) total += f.length;
        if (total > MAX_PAYLOAD) {
          this.close(1009);
          return;
        }
        if (fin) {
          const full = Buffer.concat(this.fragments, total);
          const op = this.fragOpcode;
          this.fragments = [];
          this.fragOpcode = null;
          if (op === 0x1) this.onMessage(full.toString('utf8'));
        }
      }
    }
  }
}

function createRelayServer() {
  // rooms: Map<roomId, { host: WsPeer | null, guest: WsPeer | null }>
  const rooms = new Map();

  const server = http.createServer((req, res) => {
    if (req.url === '/health' || req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'yuva-relay', rooms: rooms.size }));
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });

  server.on('upgrade', (req, socket, head) => {
    const key = req.headers['sec-websocket-key'];
    const upgrade = (req.headers.upgrade || '').toLowerCase();
    if (!key || upgrade !== 'websocket') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    let parsed;
    try {
      parsed = new URL(req.url, 'http://localhost');
    } catch (_) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const roomId = parsed.searchParams.get('room') || '';
    const role = parsed.searchParams.get('role') || '';
    if (!ROOM_RE.test(roomId) || !ROLES.has(role)) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const accept = crypto
      .createHash('sha1')
      .update(key + WS_GUID)
      .digest('base64');

    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n` +
        '\r\n'
    );

    let slot = rooms.get(roomId);
    if (!slot) {
      slot = { host: null, guest: null };
      rooms.set(roomId, slot);
    }

    const otherRole = role === 'host' ? 'guest' : 'host';

    // Replace stale connection for the same role if reconnecting
    if (slot[role]) {
      const prev = slot[role];
      slot[role] = null;
      prev.close(1000);
    }

    const peer = new WsPeer(
      socket,
      (text) => {
        if (text.startsWith('{')) return; // Ignore client control noise; app frames are base64
        const other = slot[otherRole];
        if (other && !other.closed) {
          other.sendText(text);
        }
      },
      (closedPeer) => {
        if (slot[role] === closedPeer) {
          slot[role] = null;
          const other = slot[otherRole];
          if (other && !other.closed) {
            other.sendText(JSON.stringify({ relay: 'peer_left' }));
          }
          if (!slot.host && !slot.guest) {
            rooms.delete(roomId);
          }
        }
      }
    );

    slot[role] = peer;

    if (slot.host && slot.guest) {
      const ready = JSON.stringify({ relay: 'peer_ready' });
      slot.host.sendText(ready);
      slot.guest.sendText(ready);
    }

    if (head && head.length) {
      peer._onData(head);
    }
  });

  const keepalive = setInterval(() => {
    for (const slot of rooms.values()) {
      for (const role of ['host', 'guest']) {
        const peer = slot[role];
        if (!peer) continue;
        if (!peer.alive) {
          peer.close(1001);
        } else {
          peer.alive = false;
          peer.sendPing();
        }
      }
    }
  }, 25000);
  keepalive.unref();

  server.on('close', () => clearInterval(keepalive));
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 8080);
  const server = createRelayServer();
  server.listen(port, '0.0.0.0', () => {
    console.log(`Yuva relay listening on port ${port}`);
  });
}

module.exports = { createRelayServer };
