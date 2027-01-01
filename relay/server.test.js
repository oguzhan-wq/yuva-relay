'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const crypto = require('node:crypto');
const { createRelayServer } = require('./server');

function sendClientFrame(socket, opcode, payloadBuf) {
  const mask = crypto.randomBytes(4);
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 127;
    header.writeUInt32BE(0, 2);
    header.writeUInt32BE(len, 6);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
  socket.write(Buffer.concat([header, mask, masked]));
}

function connectWs(port, path) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    const key = crypto.randomBytes(16).toString('base64');
    const queue = [];
    const waiters = [];
    let upgraded = false;
    let buf = Buffer.alloc(0);

    function emit(msg) {
      if (waiters.length) waiters.shift()(msg);
      else queue.push(msg);
    }

    socket.on('connect', () => {
      socket.write(
        `GET ${path} HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${port}\r\n` +
          `Upgrade: websocket\r\n` +
          `Connection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${key}\r\n` +
          `Sec-WebSocket-Version: 13\r\n\r\n`
      );
    });

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const header = buf.subarray(0, idx).toString('utf8');
        if (!header.startsWith('HTTP/1.1 101')) {
          reject(new Error('Upgrade failed: ' + header.split('\r\n')[0]));
          return;
        }
        upgraded = true;
        buf = buf.subarray(idx + 4);
        resolve({
          send: (text) => sendClientFrame(socket, 0x1, Buffer.from(text, 'utf8')),
          next: () =>
            queue.length
              ? Promise.resolve(queue.shift())
              : new Promise((r) => waiters.push(r)),
          close: () => socket.destroy(),
        });
      }
      while (upgraded && buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = buf.readUInt32BE(6);
          offset = 10;
        }
        if (buf.length < offset + len) return;
        const payload = buf.subarray(offset, offset + len);
        buf = buf.subarray(offset + len);
        if (opcode === 0x1) emit(payload.toString('utf8'));
      }
    });

    socket.on('error', reject);
  });
}

test('Relay connects host and guest, forwards encrypted frames including large payloads, notifies disconnect', async () => {
  const server = createRelayServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();

  try {
    const room = 'TestRoom1234567890abcd';
    const host = await connectWs(port, `/ws?room=${room}&role=host`);
    const guest = await connectWs(port, `/ws?room=${room}&role=guest`);

    assert.equal(await host.next(), '{"relay":"peer_ready"}');
    assert.equal(await guest.next(), '{"relay":"peer_ready"}');

    // Small encrypted base64 frame
    host.send('QUJDREVGR0hJSktMTU5PUA==');
    assert.equal(await guest.next(), 'QUJDREVGR0hJSktMTU5PUA==');

    // Large payload (> 65535 bytes, tests 64-bit WebSocket framing for photos/audio)
    const big = 'A'.repeat(120000);
    guest.send(big);
    assert.equal(await host.next(), big);

    // Disconnect notification
    guest.close();
    assert.equal(await host.next(), '{"relay":"peer_left"}');

    host.close();
  } finally {
    server.close();
  }
});
