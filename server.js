// Node.js VLESS over WebSocket → UR 住宅代理中继（Render / Koyeb 免费层用）
// ============================================================
// 和 Cloudflare Worker 中继（worker-ur-relay-v2.js）同一条链路，
// 换成普通 Node 服务器跑，避开 Worker 的 1101 / sockets 限制：
//   FlClash/Shadowrocket --(VLESS/WS/TLS, 443)--> 本服务
//   --(TCP + TLS, SNI=token 子域名)--> UR edge :7173
//   --(HTTP CONNECT)--> 目标网站，出口 = 家宽 IP
//
// 部署在 Render（免费，无需银行卡）或 Koyeb（免费，无需银行卡）上。
// 敏感值全部走环境变量，绝不要写进仓库：
//   VLESS_UUID     客户端节点里的 uuid（和 Worker 版同一个）
//   UR_TOKEN       UR 当前节点的 token（节点换了只改这里，重新部署）
//   UR_EDGE_HOST   by-us-fmt-5-edge-3.bringyour.com（节点换了只改这里）
//   UR_EDGE_PORT   7173
//   UR_TLS         true（生产）；false 仅本地 mock 测试用
//   PORT           平台注入（Render/Koyeb 自动给）
// 本地测试：见同目录 test-mock.js（mock 上游，不碰真实 UR）。
const http = require('http');
const net = require('net');
const tls = require('tls');
const WebSocket = require('ws');

const PORT = parseInt(process.env.PORT || '3000', 10);
const UUID = process.env.VLESS_UUID || 'd4c13be3-19a6-46c8-8e3a-6becd586b1f6';
const UR_TOKEN = process.env.UR_TOKEN || '';
const UR_EDGE_HOST = process.env.UR_EDGE_HOST || 'by-us-fmt-5-edge-3.bringyour.com';
const UR_EDGE_PORT = parseInt(process.env.UR_EDGE_PORT || '7173', 10);
const UR_TLS = process.env.UR_TLS !== 'false'; // 生产默认 true

const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');

const server = http.createServer((req, res) => {
  if (req.url === '/health') return res.end('relay-ok');
  res.writeHead(426, { 'Content-Type': 'text/plain' });
  res.end('UR relay: VLESS over WebSocket only');
});

const wss = new WebSocket.Server({ server, path: '/vless' });
wss.on('connection', (ws) => {
  ws.once('message', (first) => handleVless(ws, Buffer.from(first)));
  ws.on('error', () => { try { ws.close(); } catch {} });
});

async function handleVless(ws, first) {
  const parsed = parseVlessHeader(first);
  if (!parsed || !parsed.uuidOk) { ws.close(1008, 'bad vless header'); return; }
  if (parsed.command !== 0x01) { ws.close(1003, 'TCP only, no UDP'); return; }
  const { version, host, port, rest } = parsed;

  let upstream;
  try {
    upstream = await connectUpstream();
  } catch (e) {
    console.error('upstream connect failed:', e.message);
    ws.close(1011, 'upstream connect failed');
    return;
  }

  // 在隧道里发 HTTP CONNECT，让 UR edge 去连目标。
  upstream.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);
  const head = await readUntil(upstream, Buffer.from('\r\n\r\n'), 10000);
  if (!head || !/^HTTP\/1\.[01] 200/.test(head.text)) {
    console.error('UR CONNECT rejected:', head ? head.text.split('\r\n')[0] : 'no response');
    upstream.destroy();
    ws.close(1011, 'UR CONNECT rejected');
    return;
  }

  ws.send(Buffer.from([version, 0]));
  if (head.tail.length) ws.send(head.tail);
  if (rest.length) upstream.write(rest);

  // 双向转发
  const onWsMsg = (msg) => { if (!upstream.destroyed) upstream.write(Buffer.from(msg)); };
  ws.on('message', onWsMsg);
  upstream.on('data', (chunk) => { if (ws.readyState === WebSocket.OPEN) ws.send(chunk); });
  const cleanup = () => { try { upstream.destroy(); } catch {} try { ws.close(); } catch {} };
  ws.on('close', cleanup);
  ws.on('error', cleanup);
  upstream.on('close', cleanup);
  upstream.on('error', (e) => { console.error('upstream error:', e.message); cleanup(); });
}

function connectUpstream() {
  return new Promise((resolve, reject) => {
    const hostname = UR_TLS ? `${UR_TOKEN}.${UR_EDGE_HOST}` : UR_EDGE_HOST;
    const raw = net.connect(UR_EDGE_PORT, hostname);
    raw.once('error', reject);
    if (!UR_TLS) return raw.once('connect', () => resolve(raw));
    // TLS，SNI 就是 token 子域名——UR edge 靠 SNI 认账号。
    const secure = tls.connect({ socket: raw, servername: hostname, rejectUnauthorized: true });
    secure.once('secureConnect', () => resolve(secure));
    secure.once('error', reject);
  });
}

function parseVlessHeader(buf) {
  if (buf.length < 20) return null;
  const version = buf[0];
  const uuidOk = buf.slice(1, 17).equals(UUID_BYTES);
  let off = 17;
  const addonLen = buf[off]; off += 1 + addonLen;
  if (off + 4 > buf.length) return null;
  const command = buf[off]; off += 1;
  const port = (buf[off] << 8) | buf[off + 1]; off += 2;
  const type = buf[off]; off += 1;
  let host = '';
  if (type === 0x01) {
    if (off + 4 > buf.length) return null;
    host = [...buf.slice(off, off + 4)].join('.'); off += 4;
  } else if (type === 0x02) {
    const len = buf[off]; off += 1;
    if (off + len > buf.length) return null;
    host = buf.slice(off, off + len).toString(); off += len;
  } else if (type === 0x03) {
    if (off + 16 > buf.length) return null;
    host = '[' + [...buf.slice(off, off + 16)].map((b) => b.toString(16)).join(':') + ']'; off += 16;
  } else return null;
  return { version, uuidOk, command, host, port, rest: buf.slice(off) };
}

function readUntil(stream, sep, timeoutMs) {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { cleanup(); resolve(null); }, timeoutMs);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf(sep);
      if (idx >= 0) {
        const end = idx + sep.length;
        cleanup();
        resolve({ text: buf.slice(0, end).toString(), tail: buf.slice(end) });
      }
      if (buf.length > 65536) { cleanup(); resolve(null); }
    };
    const cleanup = () => { clearTimeout(timer); stream.removeListener('data', onData); };
    stream.on('data', onData);
  });
}

server.listen(PORT, '0.0.0.0', () => console.log(`relay listening on ${PORT}`));
