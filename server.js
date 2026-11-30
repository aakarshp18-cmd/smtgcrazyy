const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 3456;
const HOST = '0.0.0.0';

const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(ROOT, 'data');
const SECRETS_FILE = path.join(DATA_DIR, 'secrets.json');
const STORE_FILE = path.join(DATA_DIR, 'store.json');

const SESSION_COOKIE = 'smtc_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB max payload

// Strictly allowlist public static assets — server.js, data/, .env are never served
const PUBLIC_FILES = new Map([
  ['/', 'index.html'],
  ['/index.html', 'index.html'],
  ['/manifest.webmanifest', 'manifest.webmanifest'],
  ['/sw.js', 'sw.js'],
  ['/icon-192.png', 'icon-192.png'],
  ['/icon-512.png', 'icon-512.png'],
  ['/icon.svg', 'icon.svg'],
  ['/three.min.js', 'three.min.js'],
  ['/founder-aakarsh.png', 'founder-aakarsh.png'],
  ['/founder-eshan.png', 'founder-eshan.png'],
  ['/founders-banner.png', 'founders-banner.png'],
  ['/Iced_vanilla_latte_coffee_video_86fd2d07.mp4', 'Iced_vanilla_latte_coffee_video_86fd2d07.mp4'],
  ['/WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4', 'WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4'],
  ['/hot_drinks_showcase.mp4', 'hot_drinks_showcase.mp4']
]);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.png': 'image/png',
  '.svg': 'image/svg+xml'
};

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function hashPin(pin, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPinHash(pin, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  const actualBuf = crypto.scryptSync(String(pin), salt, 32);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function loadOrInitSecrets() {
  if (fs.existsSync(SECRETS_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(SECRETS_FILE, 'utf8'));
      if (parsed && parsed.sessionSecret && parsed.pins?.Eshaan && parsed.pins?.Aakarsh) {
        return parsed;
      }
    } catch (e) {}
  }

  const initial = {
    sessionSecret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    coFounders: {
      Eshaan: { label: 'Eshaan' },
      Aakarsh: { label: 'Aakarsh' }
    },
    pins: {
      Eshaan: hashPin(process.env.ESHAAN_PIN || '1111'),
      Aakarsh: hashPin(process.env.AAKARSH_PIN || '2222')
    },
    firebaseUrl: process.env.FIREBASE_RTDB_URL || '',
    firebaseAuthSecret: process.env.FIREBASE_AUTH_SECRET || ''
  };
  fs.writeFileSync(SECRETS_FILE, JSON.stringify(initial, null, 2), { mode: 0o600 });
  return initial;
}

function saveSecrets(secrets) {
  fs.writeFileSync(SECRETS_FILE, JSON.stringify(secrets, null, 2), { mode: 0o600 });
}

let secrets = loadOrInitSecrets();
let sharedStore = null;
try {
  if (fs.existsSync(STORE_FILE)) {
    sharedStore = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
  }
} catch (e) {
  sharedStore = null;
}

function sanitizeState(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const clean = { ...raw };
  delete clean.firebaseUrl;
  if (clean.coFounders) {
    clean.coFounders = {
      Eshaan: { label: clean.coFounders.Eshaan?.label || secrets.coFounders.Eshaan.label || 'Eshaan' },
      Aakarsh: { label: clean.coFounders.Aakarsh?.label || secrets.coFounders.Aakarsh.label || 'Aakarsh' }
    };
  }
  return clean;
}

function persistStore(nextState) {
  sharedStore = sanitizeState(nextState);
  fs.writeFileSync(STORE_FILE, JSON.stringify(sharedStore, null, 2), { mode: 0o600 });
}

// Per-IP login brute-force protection
const loginAttempts = new Map();
function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now - entry.windowStart > 60_000) {
    return { allowed: true };
  }
  if (entry.failures >= 6) {
    const retrySec = Math.ceil((60_000 - (now - entry.windowStart)) / 1000);
    return { allowed: false, retrySec };
  }
  return { allowed: true };
}
function recordLoginFailure(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now - entry.windowStart > 60_000) {
    loginAttempts.set(ip, { failures: 1, windowStart: now });
  } else {
    entry.failures += 1;
  }
}
function clearLoginFailures(ip) {
  loginAttempts.delete(ip);
}

// Signed HMAC-SHA256 HttpOnly Session Tokens
function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secrets.sessionSecret).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', secrets.sessionSecret).update(data).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload || !payload.operator || !payload.exp || Date.now() > payload.exp) return null;
    if (payload.operator !== 'Eshaan' && payload.operator !== 'Aakarsh') return null;
    return payload;
  } catch (e) {
    return null;
  }
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function getSession(req) {
  const cookies = parseCookies(req);
  return verifyToken(cookies[SESSION_COOKIE]);
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch (e) {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// Connected co-founder SSE subscribers for instant live sync
const sseClients = new Set();

function broadcastSyncEvent(senderOperator, updatedAt, clientId) {
  const msg = `event: state\ndata: ${JSON.stringify({ updatedBy: senderOperator, updatedAt, clientId })}\n\n`;
  for (const client of sseClients) {
    try {
      client.res.write(msg);
    } catch (e) {
      sseClients.delete(client);
    }
  }
}

// Hidden server-side Firebase RTDB mirror (never exposed to browsers)
function getUpstreamEndpoint() {
  const raw = (secrets.firebaseUrl || '').trim().replace(/\/+$/, '');
  if (!raw) return '';
  let endpoint = raw.endsWith('.json') ? raw : `${raw}/smtgcrazy_backend.json`;
  if (secrets.firebaseAuthSecret) {
    const sep = endpoint.includes('?') ? '&' : '?';
    endpoint += `${sep}auth=${encodeURIComponent(secrets.firebaseAuthSecret)}`;
  }
  return endpoint;
}

async function mirrorToUpstream(stateToSync) {
  const endpoint = getUpstreamEndpoint();
  if (!endpoint) return false;
  try {
    const res = await fetch(endpoint, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(stateToSync)
    });
    return res.ok;
  } catch (e) {
    return false;
  }
}

async function pullFromUpstreamOnBoot() {
  const endpoint = getUpstreamEndpoint();
  if (!endpoint) return;
  try {
    const res = await fetch(endpoint);
    if (!res.ok) return;
    const remote = await res.json();
    if (remote && typeof remote === 'object' && remote.updatedAt) {
      if (!sharedStore || remote.updatedAt > (sharedStore.updatedAt || 0)) {
        persistStore(remote);
      }
    }
  } catch (e) {}
}

void pullFromUpstreamOnBoot();

function isSecureRequest(req) {
  return Boolean(req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https');
}

function buildCookieHeader(value, maxAgeSec, req) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(value)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${maxAgeSec}`
  ];
  if (isSecureRequest(req)) parts.push('Secure');
  return parts.join('; ');
}

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);
  const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = decodeURIComponent(reqUrl.pathname);

  // -------------------------------------------------------------------------
  // API ROUTES (Auth, Protected State, SSE Real-time Sync, Hidden Upstream)
  // -------------------------------------------------------------------------
  if (pathname === '/healthz' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, uptime: Math.round(process.uptime()) });
  }

  if (pathname === '/api/auth/session' && req.method === 'GET') {
    const session = getSession(req);
    return sendJson(res, 200, {
      authenticated: Boolean(session),
      operator: session ? session.operator : null,
      coFounders: {
        Eshaan: { label: secrets.coFounders.Eshaan.label || 'Eshaan' },
        Aakarsh: { label: secrets.coFounders.Aakarsh.label || 'Aakarsh' }
      },
      sync: {
        mode: getUpstreamEndpoint() ? 'cloud' : 'server',
        upstreamConfigured: Boolean(getUpstreamEndpoint()),
        onlineDevices: sseClients.size
      }
    });
  }

  if (pathname === '/api/auth/login' && req.method === 'POST') {
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
    const rate = checkRateLimit(ip);
    if (!rate.allowed) {
      return sendJson(res, 429, { error: `Too many PIN attempts. Wait ${rate.retrySec}s.` });
    }

    try {
      const body = await readJsonBody(req);
      const operator = body.operator === 'Aakarsh' ? 'Aakarsh' : 'Eshaan';
      const pin = String(body.pin || '');
      if (!/^\d{4}$/.test(pin) || !verifyPinHash(pin, secrets.pins[operator])) {
        recordLoginFailure(ip);
        return sendJson(res, 401, { error: 'Incorrect 4-digit PIN. Try again.' });
      }

      clearLoginFailures(ip);
      const token = signToken({
        operator,
        exp: Date.now() + SESSION_TTL_MS,
        jti: crypto.randomBytes(12).toString('hex')
      });

      return sendJson(
        res,
        200,
        {
          ok: true,
          operator,
          coFounders: {
            Eshaan: { label: secrets.coFounders.Eshaan.label || 'Eshaan' },
            Aakarsh: { label: secrets.coFounders.Aakarsh.label || 'Aakarsh' }
          }
        },
        { 'Set-Cookie': buildCookieHeader(token, Math.floor(SESSION_TTL_MS / 1000), req) }
      );
    } catch (err) {
      return sendJson(res, 400, { error: 'Invalid login payload' });
    }
  }

  if (pathname === '/api/auth/logout' && req.method === 'POST') {
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': buildCookieHeader('', 0, req) }
    );
  }

  if (pathname === '/api/state' && req.method === 'GET') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Authentication required' });

    if (getUpstreamEndpoint() && reqUrl.searchParams.get('pull') === '1') {
      await pullFromUpstreamOnBoot();
    }

    return sendJson(res, 200, {
      state: sharedStore,
      coFounders: secrets.coFounders,
      upstreamConfigured: Boolean(getUpstreamEndpoint()),
      onlineDevices: sseClients.size
    });
  }

  if (pathname === '/api/state' && req.method === 'PUT') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Authentication required' });

    try {
      const body = await readJsonBody(req);
      const incoming = body.state || body;
      if (!incoming || typeof incoming !== 'object' || !Array.isArray(incoming.menu) || !Array.isArray(incoming.ingredients)) {
        return sendJson(res, 400, { error: 'Invalid state schema' });
      }

      const incomingUpdated = Number(incoming.updatedAt) || Date.now();
      const serverUpdated = sharedStore ? Number(sharedStore.updatedAt) || 0 : 0;
      const force = Boolean(body.force);

      if (!force && serverUpdated > incomingUpdated) {
        return sendJson(res, 409, {
          conflict: true,
          state: sharedStore,
          message: 'Newer state exists from co-founder device'
        });
      }

      incoming.updatedAt = Math.max(incomingUpdated, Date.now());
      incoming.lastUpdatedBy = session.operator;
      persistStore(incoming);

      const upstreamOk = await mirrorToUpstream(sharedStore);
      broadcastSyncEvent(session.operator, sharedStore.updatedAt, body.clientId || '');

      return sendJson(res, 200, {
        ok: true,
        updatedAt: sharedStore.updatedAt,
        upstreamMirrored: upstreamOk,
        onlineDevices: sseClients.size
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Could not save state' });
    }
  }

  if (pathname === '/api/settings' && req.method === 'POST') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Authentication required' });

    try {
      const body = await readJsonBody(req);
      const p1Name = String(body.p1Name || '').trim().slice(0, 32) || 'Eshaan';
      const p2Name = String(body.p2Name || '').trim().slice(0, 32) || 'Aakarsh';
      const p1Pin = String(body.p1Pin || '').trim();
      const p2Pin = String(body.p2Pin || '').trim();

      if (p1Pin && !/^\d{4}$/.test(p1Pin)) {
        return sendJson(res, 400, { error: 'Co-Founder 1 PIN must be 4 digits' });
      }
      if (p2Pin && !/^\d{4}$/.test(p2Pin)) {
        return sendJson(res, 400, { error: 'Co-Founder 2 PIN must be 4 digits' });
      }

      secrets.coFounders.Eshaan = { label: p1Name };
      secrets.coFounders.Aakarsh = { label: p2Name };
      if (p1Pin) secrets.pins.Eshaan = hashPin(p1Pin);
      if (p2Pin) secrets.pins.Aakarsh = hashPin(p2Pin);

      if (body.clearFirebase === true) {
        secrets.firebaseUrl = '';
        secrets.firebaseAuthSecret = '';
      } else {
        if (typeof body.firebaseUrl === 'string' && body.firebaseUrl.trim()) {
          const url = body.firebaseUrl.trim();
          if (!/^https:\/\/[a-zA-Z0-9.-]+/.test(url)) {
            return sendJson(res, 400, { error: 'Upstream sync URL must use https://' });
          }
          secrets.firebaseUrl = url;
        }
        if (typeof body.firebaseAuthSecret === 'string' && body.firebaseAuthSecret.trim()) {
          secrets.firebaseAuthSecret = body.firebaseAuthSecret.trim();
        }
      }

      saveSecrets(secrets);

      if (sharedStore) {
        sharedStore.coFounders = secrets.coFounders;
        sharedStore.updatedAt = Date.now();
        persistStore(sharedStore);
        await mirrorToUpstream(sharedStore);
        broadcastSyncEvent(session.operator, sharedStore.updatedAt, body.clientId || '');
      }

      return sendJson(res, 200, {
        ok: true,
        coFounders: secrets.coFounders,
        upstreamConfigured: Boolean(getUpstreamEndpoint())
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Invalid settings payload' });
    }
  }

  if (pathname === '/api/events' && req.method === 'GET') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Authentication required' });

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive'
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ operator: session.operator, onlineDevices: sseClients.size + 1 })}\n\n`);

    const clientObj = { res, operator: session.operator };
    sseClients.add(clientObj);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch (e) {}
    }, 25_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(clientObj);
    });
    return;
  }

  // -------------------------------------------------------------------------
  // ALLOWLISTED PUBLIC STATIC FILES ONLY
  // -------------------------------------------------------------------------
  const mappedFile = PUBLIC_FILES.get(pathname);
  if (!mappedFile) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain' });
    res.end('Method Not Allowed');
    return;
  }

  const filePath = path.join(ROOT, mappedFile);
  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const fileSize = stats.size;
    const isMedia = ext === '.mp4' || ext === '.webm' || ext === '.png' || ext === '.svg';
    const cacheHeader = isMedia ? 'public, max-age=86400' : 'no-cache';
    const rangeHeader = req.headers.range;

    if (rangeHeader) {
      const match = /bytes=(\d*)-(\d*)/.exec(rangeHeader);
      if (!match || (!match[1] && !match[2])) {
        res.writeHead(416, { 'Content-Range': `bytes */${fileSize}` });
        res.end();
        return;
      }

      let start, end;
      if (!match[1] && match[2]) {
        const suffixLen = parseInt(match[2], 10);
        start = Math.max(0, fileSize - suffixLen);
        end = fileSize - 1;
      } else {
        start = parseInt(match[1], 10);
        end = match[2] ? Math.min(fileSize - 1, parseInt(match[2], 10)) : fileSize - 1;
      }

      if (Number.isNaN(start) || Number.isNaN(end) || start >= fileSize || end >= fileSize || start > end) {
        res.writeHead(416, { 'Content-Range': `bytes */${fileSize}` });
        res.end();
        return;
      }

      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${fileSize}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': end - start + 1,
        'Content-Type': contentType,
        'Cache-Control': cacheHeader
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      const stream = fs.createReadStream(filePath, { start, end });
      stream.on('error', () => { if (!res.destroyed) res.destroy(); });
      res.on('close', () => stream.destroy());
      stream.pipe(res);
      return;
    }

    res.writeHead(200, {
      'Accept-Ranges': 'bytes',
      'Content-Length': fileSize,
      'Content-Type': contentType,
      'Cache-Control': cacheHeader
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    const stream = fs.createReadStream(filePath);
    stream.on('error', () => { if (!res.destroyed) res.destroy(); });
    res.on('close', () => stream.destroy());
    stream.pipe(res);
  });
});

function getLanUrls() {
  const urls = [];
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) {
        urls.push(`http://${net.address}:${PORT}/`);
      }
    }
  }
  return urls;
}

server.listen(PORT, HOST, () => {
  console.log(`SMTG Crazy running locally: http://127.0.0.1:${PORT}/`);
  const lan = getLanUrls();
  if (lan.length) {
    console.log(`Mobile / LAN URL(s): ${lan.join(', ')}`);
  }
});
