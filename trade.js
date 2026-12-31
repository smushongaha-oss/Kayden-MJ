import crypto from 'crypto';

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();

// Exness-generated key = 128 hex chars (32-byte seed + 32-byte public). PEM also accepted.
function loadKey(secret) {
  const s = secret.trim();
  if (s.startsWith('-----BEGIN')) return crypto.createPrivateKey(s.replace(/\\n/g, '\n'));
  if (!/^([0-9a-f]{64}|[0-9a-f]{128})$/i.test(s)) throw new Error('bad key');
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), // PKCS#8 Ed25519 header
    Buffer.from(s.slice(0, 64), 'hex'),
  ]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

async function signedFetch({ base, method, path, body, apiKey, privateKey, idem = '' }) {
  const bodyStr = body ? JSON.stringify(body) : '';
  const ts = Date.now();
  const payload = Buffer.from(JSON.stringify({
    api_key: apiKey,
    idempotency_key: idem,
    timestamp: ts,
    sign_version: 1,
    method,
    path,
    body_hash: b64url(sha256(bodyStr)),
  }));
  const headers = {
    'EXN-API-KEY': apiKey,
    'EXN-IDEMPOTENCY-KEY': idem,
    'EXN-TIMESTAMP': String(ts),
    'EXN-SIGN-VERSION': '1',
    'EXN-DATA': b64url(payload),
    'EXN-SIGN': b64url(crypto.sign(null, payload, privateKey)),
    'User-Agent': 'ExnessVercelBot/1.0',
  };
  if (body) headers['Content-Type'] = 'application/json';

  const res = await fetch(base + path, { method, headers, body: bodyStr || undefined });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error_message || data.message || `HTTP ${res.status}`);
  return data;
}

const toUrl = (h) => (/^https?:\/\//.test(h) ? h : 'https://' + h).replace(/\/+$/, '');

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });

  const {
    EXN_API_KEY: apiKey,
    EXN_PRIVATE_KEY: secret,
    EXN_ACCOUNT_ID: accountId,
    EXN_DISCOVERY_BASE_URL: gateway,
    APP_PASSWORD: password,
    MAX_VOLUME = '0.01',
  } = process.env;

  if (!apiKey || !secret || !accountId || !gateway || !password) {
    return res.status(500).json({ error: 'Missing environment variable' });
  }
  if (!crypto.timingSafeEqual(sha256(String(req.headers['x-app-password'] || '')), sha256(password))) {
    return res.status(401).json({ error: 'Wrong password' });
  }

  let privateKey;
  try {
    privateKey = loadKey(secret);
  } catch {
    return res.status(500).json({ error: 'Invalid private key format' });
  }

  const { action, instrument, side, volume, tp, sl, positionId, operationId } = req.body || {};
  const account = encodeURIComponent(accountId);
  const call = (base, method, path, body, idem) =>
    signedFetch({ base, method, path, body, apiKey, privateKey, idem });
  const safeId = (v) => /^[A-Za-z0-9._~-]+$/.test(String(v || ''));

  try {
    const bad = (msg) => res.status(400).json({ error: msg });
    if (!['account', 'positions', 'status', 'open', 'close'].includes(action)) return bad('Unknown action');
    if (action === 'status' && !safeId(operationId)) return bad('Bad operation ID');
    if (action === 'close' && !safeId(positionId)) return bad('Bad position ID');
    if (action === 'open') {
      if (!['buy', 'sell'].includes(side)) return bad('Bad side');
      if (!instrument) return bad('Instrument required');
      if (!(Number(volume) > 0 && Number(volume) <= Number(MAX_VOLUME))) {
        return bad(`Volume must be above 0 and at most ${MAX_VOLUME}`);
      }
      if (!(Number(sl) > 0)) return bad('Stop loss price required');
    }

    // Access point is resolved server-side so the browser can never redirect signed requests.
    const disc = await call(toUrl(gateway), 'GET', `/v1/trading/access-point?account_id=${account}`);
    const base = toUrl(disc.access_point);
    const root = `/v1/trading/accounts/${account}`;

    if (action === 'account') {
      return res.json(await call(base, 'GET', `/v1/configuration/accounts/${account}/account`));
    }
    if (action === 'positions') return res.json(await call(base, 'GET', `${root}/snapshot`));
    if (action === 'status') return res.json(await call(base, 'GET', `${root}/operations/${operationId}`));
    if (action === 'open') {
      const body = {
        instrument,
        side,
        volume: String(volume),
        take_profit_price: tp ? String(tp) : undefined,
        stop_loss_price: String(sl),
      };
      return res.json(await call(base, 'POST', `${root}/positions`, body, 'op-' + crypto.randomUUID()));
    }
    return res.json(await call(base, 'DELETE', `${root}/positions/${positionId}`, null, 'close-' + crypto.randomUUID()));
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
