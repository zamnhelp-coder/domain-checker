'use strict';
// فاحص نطاقات: بدون أي مكتبات خارجية، وحدات Node المدمجة فقط.
const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const dns = require('dns');
const fs = require('fs');
const path = require('path');
const url = require('url');

const PORT = parseInt(process.env.PORT, 10) || 3000;
const HOST = '0.0.0.0';
const STEP_TIMEOUT = 7000;      // مهلة كل فحص فرعي
const TOTAL_TIMEOUT = 20000;    // مهلة الطلب كله
const MIN_GAP_MS = 4000;        // أقل فاصل بين طلبين من نفس العميل
const HOURLY_MAX = 40;          // أقصى عدد طلبات في الساعة للعميل
const MAX_CONCURRENT = 5;       // أقصى عدد فحوصات متزامنة

const INDEX = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));

// ---------- أدوات ----------
function withTimeout(p, ms, label) {
  let t;
  const timer = new Promise((_, rej) => { t = setTimeout(() => rej(new Error('انتهت المهلة: ' + label)), ms); });
  return Promise.race([p, timer]).finally(() => clearTimeout(t));
}
async function settle(fn, label) {
  try { return { ok: true, data: await withTimeout(fn(), STEP_TIMEOUT, label) }; }
  catch (e) { return { ok: false, error: e.message || String(e) }; }
}

function normalizeInput(raw) {
  if (typeof raw !== 'string') throw new Error('أدخل دومين أو عنوان موقع.');
  let s = raw.trim().toLowerCase();
  if (!s || s.length > 300) throw new Error('المدخل فارغ أو طويل جدًا.');
  if (/\s/.test(s)) throw new Error('المدخل فيه مسافات.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = 'http://' + s;
  let u;
  try { u = new URL(s); } catch { throw new Error('عنوان غير صحيح.'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('يُسمح فقط بـ http وhttps.');
  if (u.username || u.password) throw new Error('عنوان غير صحيح.');
  if (u.port && !['80', '443'].includes(u.port)) throw new Error('المنافذ غير مدعومة. يتم فحص الموقع على الوضع العادي فقط.');
  const host = u.hostname.replace(/\.$/, '');
  if (!host || host.length > 253) throw new Error('الدومين غير صحيح.');
  if (net.isIP(host) || host.startsWith('[')) throw new Error('أدخل اسم دومين وليس عنوان IP.');
  const ascii = require('url').domainToASCII(host);
  if (!ascii) throw new Error('الدومين غير صحيح.');
  const labels = ascii.split('.');
  if (labels.length < 2) throw new Error('الدومين لازم يحتوي على نقطة، مثل example.com');
  for (const l of labels) {
    if (!/^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l)) throw new Error('الدومين غير صحيح.');
  }
  if (!/^[a-z]{2,63}$|^xn--[a-z0-9-]+$/.test(labels[labels.length - 1])) throw new Error('امتداد الدومين غير صحيح.');
  if (/\.(local|localhost|internal|lan|home|corp|test|invalid|onion)$/.test(ascii)) throw new Error('هذا النوع من الدومينات غير مدعوم.');
  return ascii;
}

function isPrivateIP(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  const x = ip.toLowerCase();
  if (x === '::1' || x === '::') return true;
  if (x.startsWith('::ffff:')) { const v4 = x.slice(7); return net.isIPv4(v4) ? isPrivateIP(v4) : true; }
  return /^(fc|fd|fe[89ab])/.test(x) || x.startsWith('ff') || x.startsWith('2001:db8');
}

// يحل الدومين ويرفض أي عنوان داخلي (حماية SSRF)
async function resolvePublic(host) {
  const addrs = await dns.promises.lookup(host, { all: true });
  if (!addrs.length) throw new Error('الدومين لا يحل إلى عنوان IP.');
  const pub = addrs.filter(a => !isPrivateIP(a.address));
  if (!pub.length) throw new Error('الدومين يشير إلى عنوان داخلي وغير مسموح بفحصه.');
  return pub[0];
}

// ---------- DNS ----------
async function getDNS(domain) {
  const r = new dns.promises.Resolver({ timeout: 3000, tries: 2 });
  const q = async (fn) => { try { return await fn(); } catch (e) {
    if (['ENODATA', 'ENOTFOUND', 'NODATA', 'NXDOMAIN'].includes(e.code)) return []; throw e; } };
  const [A, AAAA, MX, TXT, NS, CNAME] = await Promise.all([
    q(() => r.resolve4(domain)), q(() => r.resolve6(domain)),
    q(() => r.resolveMx(domain)), q(() => r.resolveTxt(domain)),
    q(() => r.resolveNs(domain)), q(() => r.resolveCname(domain)),
  ].map(p => p.catch(e => ({ __err: e.code || e.message }))));
  const fix = v => (v && v.__err) ? { error: v.__err } : v;
  return {
    A: fix(A), AAAA: fix(AAAA),
    MX: Array.isArray(MX) ? MX.sort((a, b) => a.priority - b.priority).map(m => m.exchange ? `${m.priority} ${m.exchange}` : `${m.priority} (لا يستقبل بريد)`) : fix(MX),
    TXT: Array.isArray(TXT) ? TXT.map(t => t.join('')) : fix(TXT),
    NS: fix(NS), CNAME: fix(CNAME),
  };
}

// ---------- WHOIS عبر RDAP (HTTPS، بدون منفذ 43) ----------
let bootstrap = null, bootstrapAt = 0;
async function getBootstrap() {
  if (bootstrap && Date.now() - bootstrapAt < 6 * 3600e3) return bootstrap;
  const res = await fetch('https://data.iana.org/rdap/dns.json', { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error('bootstrap ' + res.status);
  bootstrap = await res.json(); bootstrapAt = Date.now();
  return bootstrap;
}
async function rdapBase(tld) {
  try {
    const b = await getBootstrap();
    for (const [tlds, urls] of b.services) if (tlds.includes(tld)) return urls.find(u => u.startsWith('https')) || urls[0];
  } catch { /* نكمل بالبديل */ }
  return null;
}
function vcardName(ent) {
  const v = ent.vcardArray && ent.vcardArray[1];
  if (!v) return null;
  const fn = v.find(x => x[0] === 'fn');
  return fn ? fn[3] : null;
}
async function getWhois(domain) {
  const labels = domain.split('.');
  const tld = labels[labels.length - 1];
  const base = await rdapBase(tld);
  let lastErr = 'لم يتم العثور على بيانات التسجيل.';
  // نجرب الدومين ثم نشيل الساب دومين تدريجيًا
  for (let i = 0; i <= labels.length - 2 && i < 4; i++) {
    const name = labels.slice(i).join('.');
    const target = base ? base.replace(/\/?$/, '/') + 'domain/' + name : 'https://rdap.org/domain/' + name;
    try {
      const res = await fetch(target, { headers: { accept: 'application/rdap+json' }, signal: AbortSignal.timeout(6000), redirect: 'follow' });
      if (res.status === 404) { lastErr = 'النطاق غير مسجل أو لا توجد بيانات RDAP له.'; continue; }
      if (!res.ok) { lastErr = 'خدمة RDAP أرجعت ' + res.status; continue; }
      const j = await res.json();
      const ev = {};
      (j.events || []).forEach(e => { ev[e.eventAction] = e.eventDate; });
      const reg = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
      return {
        domain: j.ldhName || name,
        registrar: reg ? vcardName(reg) : null,
        registered: ev.registration || null,
        expires: ev.expiration || null,
        updated: ev['last changed'] || null,
        nameservers: (j.nameservers || []).map(n => (n.ldhName || '').toLowerCase()).filter(Boolean),
        status: j.status || [],
        source: 'RDAP',
      };
    } catch (e) { lastErr = e.message; }
  }
  throw new Error(lastErr);
}

// ---------- هيدرز HTTP ----------
const SEC = [
  ['strict-transport-security', 'HSTS', 'يجبر المتصفح على استخدام HTTPS.'],
  ['content-security-policy', 'CSP', 'يحدد مصادر المحتوى المسموحة ويقلل خطر XSS.'],
  ['x-frame-options', 'X-Frame-Options', 'يمنع تضمين الموقع داخل إطارات في مواقع أخرى.'],
  ['x-content-type-options', 'X-Content-Type-Options', 'يمنع المتصفح من تخمين نوع الملف (القيمة المتوقعة nosniff).'],
  ['referrer-policy', 'Referrer-Policy', 'يتحكم في معلومات المصدر المرسلة مع الروابط.'],
  ['permissions-policy', 'Permissions-Policy', 'يتحكم في صلاحيات المتصفح مثل الكاميرا والموقع.'],
];
function fetchHeaders(host, ip, scheme) {
  return new Promise((resolve, reject) => {
    const mod = scheme === 'https' ? https : http;
    const req = mod.request({
      host: ip.address, family: ip.family, port: scheme === 'https' ? 443 : 80, method: 'GET', path: '/',
      servername: host, rejectUnauthorized: false,
      headers: { host, 'user-agent': 'DomainCheckerAR/1.0', accept: '*/*', 'accept-encoding': 'identity' },
      timeout: 6000,
    }, res => {
      const out = { status: res.statusCode, headers: res.headers };
      res.destroy(); resolve(out);
    });
    req.on('timeout', () => req.destroy(new Error('انتهت المهلة')));
    req.on('error', reject);
    req.end();
  });
}
async function getHeaders(host, ip) {
  let scheme = 'https', r;
  try { r = await fetchHeaders(host, ip, 'https'); }
  catch (e) {
    scheme = 'http';
    try { r = await fetchHeaders(host, ip, 'http'); }
    catch (e2) { throw new Error('تعذر الاتصال بالموقع: ' + (e2.message || e.message)); }
  }
  const h = r.headers;
  const security = SEC.map(([key, label, why]) => ({ label, why, present: key in h, value: h[key] || null }));
  const all = {};
  Object.keys(h).slice(0, 60).forEach(k => { all[k] = Array.isArray(h[k]) ? h[k].join(', ') : String(h[k]).slice(0, 500); });
  return {
    scheme, status: r.status, location: h.location || null, server: h.server || null,
    security, score: security.filter(s => s.present).length, total: security.length, all,
  };
}

// ---------- شهادة SSL ----------
function getSSL(host, ip) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: ip.address, family: ip.family, port: 443, servername: host, rejectUnauthorized: false, timeout: 6000 }, () => {
      const c = sock.getPeerCertificate();
      const authorized = sock.authorized, err = sock.authError ? String(sock.authError) : null;
      const proto = sock.getProtocol();
      sock.end();
      if (!c || !c.valid_to) return reject(new Error('لم يتم استلام شهادة.'));
      const to = new Date(c.valid_to), from = new Date(c.valid_from);
      const days = Math.floor((to - Date.now()) / 86400000);
      const nameOk = (() => { try { return tls.checkServerIdentity(host, c) === undefined; } catch { return false; } })();
      resolve({
        issuer: (c.issuer && (c.issuer.O || c.issuer.CN)) || null,
        issuerCN: c.issuer && c.issuer.CN || null,
        subject: c.subject && c.subject.CN || null,
        altNames: (c.subjectaltname || '').split(', ').map(s => s.replace(/^DNS:/, '')).filter(Boolean).slice(0, 20),
        validFrom: from.toISOString(), validTo: to.toISOString(), daysLeft: days,
        expired: days < 0, trusted: authorized, trustError: err, hostnameMatches: nameOk, protocol: proto,
      });
    });
    sock.on('timeout', () => sock.destroy(new Error('انتهت المهلة')));
    sock.on('error', e => reject(new Error('فشل اتصال SSL: ' + e.message)));
  });
}

// ---------- الحدود ----------
const clients = new Map();
let active = 0;
function clientIP(req) {
  const xf = req.headers['x-forwarded-for'];
  if (xf) return String(xf).split(',')[0].trim();
  return req.socket.remoteAddress || 'x';
}
function rateCheck(ip) {
  const now = Date.now();
  let c = clients.get(ip);
  if (!c) { c = { last: 0, hits: [] }; clients.set(ip, c); }
  c.hits = c.hits.filter(t => now - t < 3600e3);
  if (now - c.last < MIN_GAP_MS) return 'الطلبات سريعة جدًا. انتظر ثواني وحاول تاني.';
  if (c.hits.length >= HOURLY_MAX) return 'وصلت للحد الأقصى من الطلبات في الساعة. حاول لاحقًا.';
  c.last = now; c.hits.push(now);
  return null;
}
setInterval(() => { const now = Date.now(); for (const [k, c] of clients) if (now - c.last > 3600e3) clients.delete(k); }, 600e3).unref();

// ---------- الخادم ----------
function send(res, code, body, type) {
  res.writeHead(code, {
    'content-type': type || 'application/json; charset=utf-8',
    'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
    'cache-control': 'no-store',
  });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

async function runCheck(domain) {
  const ip = await resolvePublic(domain).catch(e => ({ error: e.message }));
  const [dnsR, whoisR] = await Promise.all([settle(() => getDNS(domain), 'DNS'), settle(() => getWhois(domain), 'WHOIS')]);
  let headersR, sslR;
  if (ip.error) {
    headersR = sslR = { ok: false, error: ip.error };
  } else {
    [headersR, sslR] = await Promise.all([settle(() => getHeaders(domain, ip), 'HTTP'), settle(() => getSSL(domain, ip), 'SSL')]);
  }
  return { domain, ip: ip.error ? null : ip.address, dns: dnsR, whois: whoisR, headers: headersR, ssl: sslR };
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) return send(res, 200, INDEX, 'text/html; charset=utf-8');
  if (req.method === 'GET' && u.pathname === '/health') return send(res, 200, { ok: true });
  if (req.method === 'GET' && u.pathname === '/api/check') {
    let domain;
    try { domain = normalizeInput(u.searchParams.get('q') || ''); }
    catch (e) { return send(res, 400, { error: e.message }); }
    const limited = rateCheck(clientIP(req));
    if (limited) return send(res, 429, { error: limited });
    if (active >= MAX_CONCURRENT) return send(res, 503, { error: 'الخدمة مشغولة الآن. حاول بعد قليل.' });
    active++;
    try {
      const out = await withTimeout(runCheck(domain), TOTAL_TIMEOUT, 'الفحص');
      send(res, 200, out);
    } catch (e) { send(res, 504, { error: e.message }); }
    finally { active--; }
    return;
  }
  send(res, 404, { error: 'غير موجود' });
});
server.requestTimeout = 30000;
server.headersTimeout = 10000;
server.listen(PORT, HOST, () => console.log(`Listening on ${HOST}:${PORT}`));
