import crypto from 'crypto';

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Exness-generated key = 128 hex chars (32-byte seed + 32-byte public). PEM and 64-hex seed also accepted.
function loadKey(secret) {
  const s = String(secret || '').trim();
  if (s.startsWith('-----BEGIN')) {
    const key = crypto.createPrivateKey(s.replace(/\\n/g, '\n'));
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('bad key');
    return key;
  }
  if (!/^([0-9a-f]{64}|[0-9a-f]{128})$/i.test(s)) throw new Error('bad key');
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), // PKCS#8 Ed25519 header
    Buffer.from(s.slice(0, 64), 'hex'),
  ]);
  const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  if (s.length === 128) {
    const x = crypto.createPublicKey(key).export({ format: 'jwk' }).x || '';
    if (!Buffer.from(x, 'base64url').equals(Buffer.from(s.slice(64), 'hex'))) throw new Error('bad key');
  }
  return key;
}

function signHeaders({ apiKey, privateKey, method, path, bodyStr = '', idem = '', ts = Date.now() }) {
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
    'User-Agent': 'ExnessVercelBot/1.1',
  };
  if (bodyStr) headers['Content-Type'] = 'application/json';
  return headers;
}

async function signedFetch({ base, method, path, body, apiKey, privateKey, idem = '' }) {
  const bodyStr = body ? JSON.stringify(body) : '';
  const headers = signHeaders({ apiKey, privateKey, method, path, bodyStr, idem });
  const res = await fetch(base + path, {
    method,
    headers,
    body: bodyStr || undefined,
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
  const rawText = await res.text().catch(() => '');
  let data = {};
  try { data = rawText ? JSON.parse(rawText) : {}; } catch { data = {}; }
  if (!res.ok) {
    // Keep the broker's own words, HTTP status and failing endpoint so auth problems explain themselves.
    const shortPath = String(path).split('?')[0];
    const code = data && data.code !== undefined && data.code !== null && data.code !== '' ? data.code : null;
    const jsonMsg = data && (data.error_message || data.message) ? String(data.error_message || data.message) : '';
    const desc = data && data.description ? String(data.description) : '';
    const head = jsonMsg ? (code !== null ? `${jsonMsg} (${code})` : jsonMsg) : `HTTP ${res.status}`;
    const tail = jsonMsg ? ` [HTTP ${res.status}]` : (/^\s*</.test(rawText) ? ' [non-JSON response body]' : '');
    const err = new Error(`${head} @ ${method} ${shortPath}${tail}${desc ? ': ' + desc : ''}`);
    err.status = res.status;
    err.code = code;
    err.apiMessage = jsonMsg || `HTTP ${res.status}`;
    err.apiDescription = desc;
    err.path = shortPath;
    throw err;
  }
  return data;
}

// Shape-only classifiers for the diagnostics in action "check": they never reveal a key's value.
function keyKind(s) {
  if (/^exnsk-/i.test(s)) return 'exnsk-identifier';
  if (/^[0-9a-f]{128}$/i.test(s)) return '128-hex';
  if (/^[0-9a-f]{64}$/i.test(s)) return '64-hex';
  if (/^-----BEGIN/.test(s)) return 'pem';
  return 'other';
}
function secretKind(s) {
  if (/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(s)) return 'pem';
  if (/^[0-9a-f]{128}$/i.test(s)) return '128-hex';
  if (/^[0-9a-f]{64}$/i.test(s)) return '64-hex';
  return 'other';
}
const hostOf = (u) => { const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(String(u || '')); return m ? m[1] : ''; };

const toUrl = (h) => (/^https?:\/\//.test(h) ? h : 'https://' + h).replace(/\/+$/, '');
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
const num = (v, d) => { const n = Number(v); return Number.isFinite(n) ? n : d; };
const int = (v, d, a, b) => clamp(Math.round(num(v, d)), a, b);

const TF_SEC = { S1: 1, S5: 5, S15: 15, M1: 60, M3: 180, M5: 300, M10: 600, M15: 900, M30: 1800, H1: 3600, H2: 7200, H4: 14400, D1: 86400 };
const DAYS = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };

// Class-diverse priority so a short scan still covers forex, metals, crypto, energies and indices.
const PRIORITY = [
  'EURUSD', 'GBPUSD', 'USDJPY', 'AUDUSD', 'USDCAD', 'USDCHF', 'NZDUSD',
  'XAUUSD', 'XAGUSD', 'BTCUSD', 'ETHUSD', 'USOIL', 'XTIUSD', 'UKOIL', 'XNGUSD',
  'US30', 'NAS100', 'SPX500', 'USTEC', 'US500', 'GER40', 'UK100', 'JPN225', 'JP225',
  'XRPUSD', 'SOLUSD', 'LTCUSD', 'BNBUSD', 'DOGEUSD', 'ADAUSD',
];

function parseSessionBound(s) {
  const m = /^\s*([A-Za-z]{3})[a-z]*\.?,?\s*(\d{1,2}):(\d{2})(?::(\d{2}))?\s*$/.exec(String(s == null ? '' : s));
  if (!m) return null;
  const d = DAYS[m[1].toLowerCase()];
  if (d === undefined) return null;
  const mon = (d + 6) % 7; // Monday = 0 ... Sunday = 6
  return mon * 86400 + (+m[2]) * 3600 + (+m[3]) * 60 + (+(m[4] || 0));
}

function sessionOpen(cond, now = new Date()) {
  const sessions = Array.isArray(cond && cond.trade_sessions) ? cond.trade_sessions : [];
  if (!sessions.length) return true;
  const nowW = ((now.getUTCDay() + 6) % 7) * 86400 + now.getUTCHours() * 3600 + now.getUTCMinutes() * 60 + now.getUTCSeconds();
  for (const s of sessions) {
    if (!s || (s.trade_mode && s.trade_mode !== 'enabled')) continue;
    const ws = parseSessionBound(s.week_start_time);
    const we = parseSessionBound(s.week_end_time);
    const a = ws === null ? 0 : ws;
    const b = we === null ? 7 * 86400 - 1 : we;
    if (a <= b ? (nowW >= a && nowW <= b) : (nowW >= a || nowW <= b)) return true;
  }
  return false;
}

function normalizeCandles(raw) {
  const out = [];
  for (const r of Array.isArray(raw) ? raw : []) {
    if (!r || typeof r !== 'object') continue;
    const t = Date.parse(r.time);
    if (!Number.isFinite(t)) continue;
    const b = r.bid && typeof r.bid === 'object' ? r.bid : r;
    const a = r.ask && typeof r.ask === 'object' ? r.ask : r;
    const c = {
      t,
      bh: num(b.high, NaN), bl: num(b.low, NaN), bc: num(b.close, NaN),
      ah: num(a.high, NaN), al: num(a.low, NaN), ac: num(a.close, NaN),
    };
    if ([c.bh, c.bl, c.bc, c.ah, c.al, c.ac].some((x) => !Number.isFinite(x))) continue;
    out.push(c);
  }
  out.sort((x, y) => x.t - y.t);
  return out;
}

function analyzeInstrument(cond, rawCandles, opt, nowMs = Date.now()) {
  const c = cond || {};
  const why = [];
  if (c.trade_mode && c.trade_mode !== 'enabled') why.push('trading_disabled');
  if (!sessionOpen(c, new Date(nowMs))) why.push('session_closed');
  const vmin = num(c.volume_min, 0), vmax = num(c.volume_max, 0), vstep = num(c.volume_step, 0);
  if (vmin > 0 && vmin > opt.maxVolume + 1e-12) why.push('min_volume_above_limit');

  const row = { ok: false, why, cat: c.category || '', exec: c.exec_mode || '', vmin, vmax, vstep };
  const rows = normalizeCandles(rawCandles);
  if (rows.length < 6) { why.push('not_enough_candles'); return row; }
  const use = rows.slice(-Math.max(10, opt.candles));
  const n = use.length;
  const last = use[n - 1];
  const ageMs = nowMs - last.t;
  row.ageS = Math.max(0, Math.round(ageMs / 1000));
  if (ageMs > opt.staleMs) why.push('stale_quotes');
  if (ageMs < -5 * 60000) why.push('future_candles');

  const lastBid = last.bc, lastAsk = last.ac;
  const lastMid = (lastBid + lastAsk) / 2;
  if (!(lastBid > 0 && lastAsk >= lastBid && lastMid > 0)) { why.push('bad_quote'); return row; }
  const spreadAbs = lastAsk - lastBid;
  const spreadPct = spreadAbs / lastMid;
  const digits = clamp(Number.isInteger(c.point_digits) ? c.point_digits : (lastMid >= 100 ? 2 : 5), 0, 10);

  const ranges = [], spreads = [];
  for (const k of use) {
    const mid = (k.bc + k.ac) / 2;
    if (!(mid > 0)) continue;
    ranges.push(((k.bh - k.bl + (k.ah - k.al)) / 2) / mid);
    spreads.push(Math.max(0, k.ac - k.bc) / mid);
  }
  const atrWin = ranges.slice(-Math.min(ranges.length, 14));
  const atrPct = atrWin.reduce((s, x) => s + x, 0) / Math.max(1, atrWin.length);
  const spWin = spreads.slice(-Math.min(spreads.length, 10)).sort((a, b) => a - b);
  const medSpreadPct = spWin.length ? spWin[Math.floor(spWin.length / 2)] : spreadPct;

  const back = Math.min(10, n - 1);
  const prevMid = (use[n - 1 - back].bc + use[n - 1 - back].ac) / 2;
  const momPct = prevMid > 0 ? (lastMid - prevMid) / prevMid : 0;
  const side = momPct >= 0 ? 'buy' : 'sell';

  // Cost: spread relative to how far the market actually travels. Activity: 1-min range vs target. Momentum: move vs noise.
  const costScore = atrPct > 0 ? clamp(1 - Math.max(spreadPct, medSpreadPct) / atrPct, 0, 1) : 0;
  const activityScore = clamp(atrPct / opt.activityTarget, 0, 1);
  const momStrength = clamp(Math.abs(momPct) / (atrPct * Math.sqrt(back) + 1e-12), 0, 1);
  const score = Math.round(1000 * (0.45 * costScore + 0.35 * activityScore + 0.20 * momStrength)) / 10;

  const atrAbs = atrPct * lastMid;
  const tick = Math.pow(10, -digits);
  const slDist = Math.max(opt.slAtr * atrAbs, 2 * spreadAbs, 10 * tick);
  const tpDist = Math.max(opt.tpAtr * atrAbs, 1.2 * slDist, spreadAbs);
  const entryPx = side === 'buy' ? lastAsk : lastBid;
  const slPx = side === 'buy' ? entryPx - slDist : entryPx + slDist;
  const tpPx = side === 'buy' ? entryPx + tpDist : entryPx - tpDist;
  const px = (v) => v.toFixed(digits);
  if (!(atrPct > 0)) why.push('no_movement');
  if (!(slPx > 0)) why.push('sl_invalid');
  if (!(tpPx > 0)) why.push('tp_invalid');
  if (opt.minScore > 0 && score < opt.minScore) why.push('below_min_score');

  row.ok = why.length === 0;
  row.score = score;
  row.side = side;
  row.bid = lastBid;
  row.ask = lastAsk;
  row.entry = px(entryPx);
  row.spread = spreadAbs;
  row.spreadPct = spreadPct;
  row.atrPct = atrPct;
  row.momPct = momPct;
  row.digits = digits;
  row.sl = row.ok ? px(slPx) : null;
  row.tp = row.ok ? px(tpPx) : null;
  return row;
}

function alignVolume(vol, cond) {
  const vmin = num(cond && cond.volume_min, 0), vmax = num(cond && cond.volume_max, 0), vstep = num(cond && cond.volume_step, 0);
  const min = vmin > 0 ? vmin : 0;
  const step = vstep > 0 ? vstep : 0;
  let v = Math.max(vol, min);
  if (step > 0) v = min + Math.floor((v - min) / step + 1e-9) * step;
  if (vmax > 0 && v > vmax) v = step > 0 ? min + Math.floor((vmax - min) / step + 1e-9) * step : vmax;
  if (!(v > 0) || (vmax > 0 && v > vmax + 1e-12) || (min > 0 && v < min - 1e-9)) return null;
  const dec = (String(cond && cond.volume_step != null ? cond.volume_step : '').split('.')[1] || '').length;
  return dec ? v.toFixed(Math.min(8, dec)) : String(Number(v.toFixed(8)));
}

function parseList(v) {
  return new Set(String(v || '').split(',').map((s) => s.trim().toUpperCase()).filter(Boolean));
}

function orderInstruments(list, allow, deny) {
  const set = new Set(list);
  const allowSet = allow && allow.size ? allow : null;
  const denySet = deny || new Set();
  const out = [], seen = new Set();
  const push = (s) => {
    if (set.has(s) && !seen.has(s) && !denySet.has(s) && (!allowSet || allowSet.has(s))) { seen.add(s); out.push(s); }
  };
  for (const s of PRIORITY) push(s);
  for (const s of [...set].sort()) push(s);
  return out;
}

function readLimits(resp) {
  const out = { maxCandles: 0, minIntervalMs: 0, condIntervalMs: 0 };
  try {
    const methods = (resp && resp.limits && resp.limits.rest && resp.limits.rest.methods) || [];
    const pick = (id, re) => methods.find((m) => m && m.api_operation_id === id) || methods.find((m) => m && re.test(String(m.path || '')));
    const rate = (m) => {
      const lim = num(m && m.rate_limit && m.rate_limit.limit, 0), win = num(m && m.rate_limit && m.rate_limit.window_seconds, 0);
      return lim > 0 && win > 0 ? Math.ceil((win * 1000) / lim) : 0;
    };
    const c = pick('getCandleHistory', /\/candles(\?|$)/);
    if (c) {
      out.maxCandles = num(c.limits && c.limits.max_candles_per_request, 0);
      out.minIntervalMs = rate(c);
    }
    const cond = pick('getInstrumentCondition', /\/conditions$/);
    if (cond) out.condIntervalMs = rate(cond);
  } catch (_) { /* limits are advisory; defaults still work */ }
  return out;
}

function makePacer(ms) {
  let slot = 0;
  return async (deadline) => {
    if (!(ms > 0)) return;
    const now = Date.now();
    const wait = Math.max(0, slot - now);
    if (wait > 0) {
      if (deadline && now + wait > deadline) { const e = new Error('deferred'); e.defer = true; throw e; }
      await sleep(wait);
    }
    slot = Math.max(Date.now(), slot) + ms;
  };
}

function scanOpts(env, maxVolume) {
  return {
    batch: int(env.SCAN_BATCH, 12, 1, 20),
    maxBatch: 20,
    concurrency: int(env.SCAN_CONCURRENCY, 3, 1, 6),
    budgetMs: int(env.SCAN_BUDGET_MS, 7500, 1500, 25000),
    staleMs: int(env.SCAN_STALE_MS, 180000, 30000, 900000),
    minIntervalMs: int(env.SCAN_MIN_INTERVAL_MS, 0, 0, 3000),
    tf: TF_SEC[env.SCAN_TIMEFRAME] ? env.SCAN_TIMEFRAME : 'M1',
    candles: int(env.SCAN_CANDLES, 30, 10, 90),
    autoScan: int(env.SCAN_MAX, 12, 1, 20),
    activityTarget: Math.max(1e-6, num(env.SCAN_ACTIVITY_ATR_PCT, 0.0006)),
    slAtr: clamp(num(env.AUTO_SL_ATR, 1.5), 0.2, 20),
    tpAtr: clamp(num(env.AUTO_TP_ATR, 2.5), 0.2, 50),
    minScore: clamp(num(env.MIN_SCORE, 0), 0, 100),
    maxVolume,
    allow: parseList(env.SCAN_SYMBOLS),
    deny: parseList(env.SCAN_EXCLUDE),
  };
}

function rankRows(rows) {
  const ready = rows.filter((r) => r && r.ok).sort((a, b) => b.score - a.score);
  const rest = rows.filter((r) => r && !r.ok).sort((a, b) => String(a.i).localeCompare(String(b.i)));
  return ready.concat(rest);
}

async function loadInstruments(call, account) {
  let data;
  try {
    data = await call('GET', `/v1/configuration/accounts/${account}/instruments?tradable_only=true`);
  } catch (_) {
    data = await call('GET', `/v1/configuration/accounts/${account}/instruments`);
  }
  const list = Array.isArray(data && data.instruments) ? data.instruments : [];
  return list.filter((s) => typeof s === 'string' && /^[A-Za-z0-9._-]{1,11}$/.test(s));
}

async function fetchCandles(call, account, sym, tf, cnt) {
  const tfMs = (TF_SEC[tf] || 60) * 1000;
  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const q = `/v1/market-data/accounts/${account}/candles?instrument=${encodeURIComponent(sym)}&price_type=both&timeframe=${tf}`;
  const from = encodeURIComponent(iso(now - cnt * tfMs));
  try {
    const d = await call('GET', `${q}&from=${from}&to=${encodeURIComponent(iso(now))}`);
    if (d && Array.isArray(d.candles)) return d.candles;
  } catch (e) {
    if (!(e.status === 400)) throw e;
  }
  const d = await call('GET', `${q}&from=${from}&count=${cnt}`);
  return d && Array.isArray(d.candles) ? d.candles : [];
}

async function collectScan(call, account, opt, target) {
  const deadline = Date.now() + opt.budgetMs;
  const lim = readLimits(await call('GET', `/v1/configuration/accounts/${account}/limits`).catch(() => null));
  const cnt = Math.min(opt.candles, lim.maxCandles > 0 ? Math.max(10, lim.maxCandles) : opt.candles);
  const condGate = makePacer(Math.max(opt.minIntervalMs, lim.condIntervalMs || 0));
  const candleGate = makePacer(Math.max(opt.minIntervalMs, lim.minIntervalMs || 0));

  async function scanOne(sym) {
    let cond;
    try {
      await condGate(deadline);
      cond = await call('GET', `/v1/configuration/accounts/${account}/instruments/${encodeURIComponent(sym)}/conditions`);
    } catch (e) {
      if (e && e.defer) throw e;
      return { i: sym, ok: false, why: ['conditions_failed'], err: e.message };
    }
    // Skip the candle request when the instrument cannot trade right now (saves rate limit).
    const pre = [];
    if (cond && cond.trade_mode && cond.trade_mode !== 'enabled') pre.push('trading_disabled');
    if (!sessionOpen(cond, new Date())) pre.push('session_closed');
    const vmin = num(cond && cond.volume_min, 0);
    if (vmin > 0 && vmin > opt.maxVolume + 1e-12) pre.push('min_volume_above_limit');
    if (pre.length) return { i: sym, ok: false, why: pre, cat: (cond && cond.category) || '' };
    let raw;
    try {
      await candleGate(deadline);
      raw = await fetchCandles(call, account, sym, opt.tf, cnt);
    } catch (e) {
      if (e && e.defer) throw e;
      return { i: sym, ok: false, why: [String(e.apiMessage || e.message || 'candles_failed').toLowerCase()], cat: (cond && cond.category) || '' };
    }
    return Object.assign({ i: sym }, analyzeInstrument(cond, raw, opt, Date.now()));
  }

  if (target.single) {
    let row;
    try { row = await scanOne(target.single); }
    catch (e) { row = { i: target.single, ok: false, why: ['deferred'] }; }
    return { total: 1, offset: 0, nextOffset: 1, rows: [row], stalled: false };
  }

  const list = target.list, offset = target.offset, n = Math.max(0, Math.min(target.limit, list.length - offset));
  const results = new Array(n).fill(null);
  let next = 0, deferred = false;
  async function worker() {
    for (;;) {
      if (deferred) return;
      const k = next++;
      if (k >= n) return;
      if (Date.now() > deadline) { deferred = true; return; }
      let r;
      try { r = await scanOne(list[offset + k]); }
      catch (e) {
        if (e && e.defer) { deferred = true; return; }
        r = { i: list[offset + k], ok: false, why: ['scan_error'] };
      }
      results[k] = r;
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(opt.concurrency, n)) }, worker));
  let processed = 0;
  while (processed < n && results[processed]) processed++;
  return { total: list.length, offset, nextOffset: offset + processed, rows: results.slice(0, processed), stalled: deferred && processed === 0 };
}

export const config = { maxDuration: 30 };

const AP_TTL_MS = 10 * 60 * 1000;
const apCache = new Map();

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });

  const envStr = (k) => String(process.env[k] == null ? '' : process.env[k]);
  const rawApiKey = envStr('EXN_API_KEY'), rawSecret = envStr('EXN_PRIVATE_KEY');
  const rawAccount = envStr('EXN_ACCOUNT_ID'), rawGateway = envStr('EXN_DISCOVERY_BASE_URL');
  // Dashboard pastes often carry a trailing space or newline; trim everything except the password.
  const apiKey = rawApiKey.trim(), secret = rawSecret.trim(), accountId = rawAccount.trim(), gateway = rawGateway.trim();
  const password = envStr('APP_PASSWORD');
  const MAX_VOLUME = process.env.MAX_VOLUME || '0.01';

  const missing = [['EXN_API_KEY', apiKey], ['EXN_PRIVATE_KEY', secret], ['EXN_ACCOUNT_ID', accountId], ['EXN_DISCOVERY_BASE_URL', gateway], ['APP_PASSWORD', password]]
    .filter((p) => !p[1]).map((p) => p[0]);
  if (missing.length) return res.status(500).json({ error: `Missing environment variable: ${missing.join(', ')}` });
  if (!crypto.timingSafeEqual(sha256(String(req.headers['x-app-password'] || '')), sha256(password))) {
    return res.status(401).json({ error: 'Wrong password' });
  }

  let privateKey;
  try {
    privateKey = loadKey(secret);
  } catch {
    return res.status(500).json({ error: `Invalid private key format (EXN_PRIVATE_KEY is ${secretKind(secret)}, ${secret.length} characters)` });
  }

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  if (!body || typeof body !== 'object') body = {};

  const { action, instrument, side, volume, tp, sl, positionId, operationId } = body;
  const account = encodeURIComponent(accountId);
  const safeId = (v) => /^[A-Za-z0-9._~-]{1,64}$/.test(String(v || ''));
  const safeInstrument = (v) => /^[A-Za-z0-9._-]{1,11}$/.test(String(v || ''));
  const maxVolume = num(MAX_VOLUME, 0.01) > 0 ? num(MAX_VOLUME, 0.01) : 0.01;

  try {
    const bad = (msg) => res.status(400).json({ error: msg });
    if (!['account', 'positions', 'status', 'open', 'close', 'scan', 'auto', 'check'].includes(action)) return bad('Unknown action');
    if (action === 'status' && !safeId(operationId)) return bad('Bad operation ID');
    if (action === 'close' && !safeId(positionId)) return bad('Bad position ID');
    if (['open', 'auto', 'scan'].includes(action) && instrument != null && instrument !== '' && !safeInstrument(instrument)) return bad('Bad instrument');
    if (action === 'open') {
      if (!['buy', 'sell'].includes(side)) return bad('Bad side');
      if (!instrument) return bad('Instrument required');
      if (!(Number(volume) > 0 && Number(volume) <= maxVolume)) {
        return bad(`Volume must be above 0 and at most ${MAX_VOLUME}`);
      }
      if (!(Number(sl) > 0)) return bad('Stop loss price required');
    }
    if (action === 'auto' && !(Number(volume) > 0 && Number(volume) <= maxVolume)) {
      return bad(`Volume must be above 0 and at most ${MAX_VOLUME}`);
    }

    if (action === 'check') {
      // Read-only self-test: reports the shape of the stored settings (never their values) and what Exness answers.
      const env = {
        api_key_kind: keyKind(apiKey),
        api_key_length: apiKey.length,
        api_key_had_spaces: rawApiKey !== apiKey,
        api_key_equals_private_key: apiKey === secret || (secret.length === 128 && apiKey === secret.slice(0, 64)),
        private_key_kind: secretKind(secret),
        private_key_had_spaces: rawSecret !== secret,
        account_id_digits: /^\d+$/.test(accountId),
        account_id_length: accountId.length,
        discovery_base_url: toUrl(gateway),
      };
      const hints = [];
      if (env.api_key_equals_private_key) hints.push('EXN_API_KEY holds the same value as EXN_PRIVATE_KEY. It must be the API key identifier (starts with exnsk-) shown in API Management, not the signing key.');
      else if (env.api_key_kind !== 'exnsk-identifier') hints.push('EXN_API_KEY does not look like an API key identifier (expected something starting with exnsk-). Copy the identifier shown when the key was created, not the key name or the private key.');
      if (env.api_key_had_spaces) hints.push('EXN_API_KEY had leading/trailing whitespace; it is trimmed automatically now.');
      if (env.private_key_had_spaces) hints.push('EXN_PRIVATE_KEY had leading/trailing whitespace; it is trimmed automatically now.');
      if (!env.account_id_digits) hints.push('EXN_ACCOUNT_ID should be the numeric trading account number.');

      const out = { ok: false, env, hints, discovery: { ok: false }, account: { ok: false }, error: '' };
      const failInfo = (e) => ({ ok: false, status: e.status ?? null, code: e.code ?? null, message: e.apiMessage || e.message, description: e.apiDescription || '' });
      let ap = '';
      try {
        const disc = await signedFetch({ base: toUrl(gateway), method: 'GET', path: `/v1/trading/access-point?account_id=${account}`, apiKey, privateKey });
        ap = toUrl(disc.access_point || '');
        if (!/^https:\/\//.test(ap)) throw new Error('Discovery response has no valid https access point');
        out.discovery = { ok: true, host: hostOf(ap) };
      } catch (e) {
        out.discovery = failInfo(e);
        out.error = e.message;
        if (e.code === 1000) hints.push('Exness says the API key is unknown, expired or mismatched: in API Management check the key exists and has not expired, that EXN_API_KEY is its identifier, and that EXN_PRIVATE_KEY is the signing key issued with that same key. If unsure, create a new key (Trading: Full access, one account; leave allowed IPs empty) and update both EXN_API_KEY and EXN_PRIVATE_KEY together.');
      }
      if (ap) {
        try {
          const a = await signedFetch({ base: ap, method: 'GET', path: `/v1/configuration/accounts/${account}/account`, apiKey, privateKey });
          const st = (a && a.settings) || {};
          out.account = { ok: true, account_id: a.account_id, is_demo: !!a.is_demo, currency: st.currency || null, trade_mode: st.trade_mode || 'unknown', account_status: st.account_status || 'unknown' };
          out.ok = true;
        } catch (e) {
          out.account = failInfo(e);
          out.error = e.message;
          if (e.code === 1000) hints.push('Exness rejected the API key on the account endpoint too; see the hint above.');
          if (e.code === 1002) hints.push('Exness refused this key for the account: check the key has Trading Full access for this account and that allowed IPs (if set) do not block Vercel.');
          if (e.code === 2000) hints.push('Exness does not find EXN_ACCOUNT_ID for this key: use the trading account number the key was created for.');
        }
      }
      return res.json(out);
    }

    // Access point is resolved server-side so the browser can never redirect signed requests. Cached because discovery is rate limited.
    const cacheKey = `${gateway}|${accountId}`;
    let base;
    const cached = apCache.get(cacheKey);
    if (cached && cached.exp > Date.now()) {
      base = cached.base;
    } else {
      const disc = await signedFetch({
        base: toUrl(gateway), method: 'GET', path: `/v1/trading/access-point?account_id=${account}`, apiKey, privateKey,
      });
      base = toUrl(disc.access_point);
      if (!/^https:\/\//.test(base)) throw new Error('Discovery response has no valid https access point');
      apCache.set(cacheKey, { base, exp: Date.now() + AP_TTL_MS });
    }
    const call = (method, path, ob, idem) => signedFetch({ base, method, path, body: ob, apiKey, privateKey, idem });
    const cfgRoot = `/v1/configuration/accounts/${account}`;
    const root = `/v1/trading/accounts/${account}`;

    if (action === 'account') return res.json(await call('GET', `${cfgRoot}/account`));
    if (action === 'positions') return res.json(await call('GET', `${root}/snapshot`));
    if (action === 'status') return res.json(await call('GET', `${root}/operations/${operationId}`));
    if (action === 'open') {
      const order = {
        instrument,
        side,
        volume: String(volume),
        take_profit_price: tp ? String(tp) : undefined,
        stop_loss_price: String(sl),
      };
      return res.json(await call('POST', `${root}/positions`, order, 'op-' + crypto.randomUUID()));
    }
    if (action === 'close') {
      return res.json(await call('DELETE', `${root}/positions/${positionId}`, null, 'close-' + crypto.randomUUID()));
    }

    // ---- scan / auto: find the single most available ready symbol on the account ----
    const opt = scanOpts(process.env, maxVolume);
    if (action === 'auto') {
      opt.slAtr = clamp(num(body.slAtr, opt.slAtr), 0.2, 20);
      opt.tpAtr = clamp(num(body.tpAtr, opt.tpAtr), 0.2, 50);
      opt.minScore = clamp(num(body.minScore, opt.minScore), 0, 100);
    }

    const acc = await call('GET', `${cfgRoot}/account`).catch(() => null);
    const settings = (acc && acc.settings) || {};
    const accountInfo = {
      account_id: acc ? acc.account_id : String(accountId),
      is_demo: acc ? !!acc.is_demo : null,
      currency: settings.currency || null,
      account_type: acc ? acc.account_type || '' : '',
      trade_mode: settings.trade_mode || 'unknown',
      account_status: settings.account_status || 'unknown',
      tradable: !(settings.trade_mode && settings.trade_mode !== 'enabled') && settings.account_status !== 'close_only',
    };
    const ordered = orderInstruments(await loadInstruments(call, account), opt.allow, opt.deny);

    if (action === 'scan') {
      const total = ordered.length;
      const offset = int(body.offset, 0, 0, total);
      const limit = int(body.limit, opt.batch, 1, opt.maxBatch);
      const r = await collectScan(call, account, opt, { list: ordered, offset, limit });
      const rows = rankRows(r.rows);
      return res.json({
        ok: true,
        total,
        offset,
        nextOffset: r.stalled ? offset : r.nextOffset,
        stalled: !!r.stalled,
        scanned: rows,
        ready: rows.filter((x) => x.ok).length,
        account: accountInfo,
      });
    }

    // action === 'auto'
    if (!accountInfo.tradable) {
      return res.json({
        ok: false,
        error: `Account is not enabled for trading (trade_mode=${accountInfo.trade_mode}, account_status=${accountInfo.account_status})`,
        account: accountInfo,
      });
    }
    const target = instrument ? { single: String(instrument) } : { list: ordered, offset: 0, limit: opt.autoScan };
    const r = await collectScan(call, account, opt, target);
    const rows = rankRows(r.rows);
    const pick = rows.find((x) => x.ok) || null;
    const scan = { total: target.single ? 1 : ordered.length, rows, best: pick };
    if (!pick) {
      const error = target.single && rows[0]
        ? `Instrument ${rows[0].i} is not ready: ${(rows[0].why || ['unknown']).join(', ')}`
        : `No ready symbol found among the ${rows.length} scanned instruments`;
      return res.json({ ok: false, error, scan, account: accountInfo });
    }

    const volTxt = alignVolume(Number(volume), { volume_min: pick.vmin, volume_max: pick.vmax, volume_step: pick.vstep });
    if (!volTxt || Number(volTxt) > maxVolume + 1e-12) {
      return res.json({ ok: false, error: 'Volume cannot satisfy the instrument volume rules within MAX_VOLUME', pick, scan, account: accountInfo });
    }
    const order = { instrument: pick.i, side: pick.side, volume: volTxt, stop_loss_price: pick.sl };
    if (pick.tp) order.take_profit_price = pick.tp;
    if (pick.exec === 'instant' && pick.entry) order.price = pick.entry;
    if (body.dryRun === true) {
      return res.json({ ok: true, dryRun: true, pick, volume: volTxt, ack: null, order, scan, account: accountInfo });
    }
    // 202 means accepted; final fill/reject arrives as a transaction_event and can be checked with action "status".
    const ack = await call('POST', `${root}/positions`, order, 'op-' + crypto.randomUUID());
    return res.json({ ok: true, pick, volume: volTxt, ack, order, scan, account: accountInfo });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}

export const __test = {
  signHeaders, loadKey, sessionOpen, parseSessionBound, normalizeCandles, apCache,
  analyzeInstrument, alignVolume, orderInstruments, parseList, readLimits, scanOpts, rankRows, fetchCandles, toUrl, TF_SEC,
  keyKind, secretKind, hostOf,
};
