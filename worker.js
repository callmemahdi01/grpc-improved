import { connect } from 'cloudflare:sockets';

const UUID = '00000000-0000-4000-8000-000000000000';
const SERVICE_NAME = 'grpc';
const PROXY_IPS = [
  '107.189.2.206:8443',
  '159.60.146.81:443',
  '159.60.146.82:443',
  '185.65.151.81:443',
  '178.20.208.255:8443',
  '111.88.227.71:2053',
];
const NAT64_PREFIXES = ['2a00:1098:2b::', '2a01:4f8:c2c:123f:64::', '2a01:4f9:c010:3f02:64::'];
const CONNECT_TIMEOUT_MS = 3000;
const PING_TIMEOUT_MS = 2000;
const KV_KEY = 'proxy_ips';
const KV_COUNTRY_KEY = 'proxy_country';
const MAX_PROXIES = 10;
const MAX_REPLAY = 1 << 16;
const MAX_FRAME = 1 << 20;
const READ_SIZE = 1 << 16;
const PROXY_TTL_MS = 60000;
const DNS_TTL_MS = 300000;
const PROXY_LIST_URL = 'https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/';
const ADDRESS = /^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/;
const HTML_TYPE = 'text/html; charset=utf-8';

const USER_ID = Uint8Array.from(UUID.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
const PATHS = new Set([`/${SERVICE_NAME}/Tun`, `/${SERVICE_NAME}/TunMulti`]);
const decoder = new TextDecoder();
const encoder = new TextEncoder();
const goodRoutes = new Map();
const dnsCache = new Map();
let proxyCache;
let proxyExpires = 0;
let regionNames;

const noop = () => {};

const remember = (map, key, value, limit) => {
  if (map.size >= limit && !map.has(key)) map.delete(map.keys().next().value);
  map.set(key, value);
};

const encodeFrame = (data, pad) => {
  const size = data.length + pad;
  const body = size + (size < 128 ? 2 : size < 16384 ? 3 : 4);
  const out = new Uint8Array(5 + body);
  out[1] = body >>> 24;
  out[2] = body >>> 16;
  out[3] = body >>> 8;
  out[4] = body;
  out[5] = 10;
  let i = 6;
  let v = size;
  for (; v >= 128; v >>>= 7) out[i++] = v | 128;
  out[i++] = v;
  out.set(data, i + pad);
  return out;
};

const encodeTrailer = (code) => {
  const text = encoder.encode(`grpc-status:${code}\r\n`);
  return Uint8Array.of(0x80, 0, 0, 0, text.length, ...text);
};

const parseHeader = (d) => {
  if (d.length < 22 || d[0] !== 0) return null;
  for (let i = 0; i < 16; i++) if (d[i + 1] !== USER_ID[i]) return null;
  let p = 18 + d[17];
  if (p + 4 > d.length) return null;
  const cmd = d[p];
  const port = (d[p + 1] << 8) | d[p + 2];
  const type = d[p + 3];
  p += 4;
  let host;
  if (type === 1) {
    if (p + 4 > d.length) return null;
    host = `${d[p]}.${d[p + 1]}.${d[p + 2]}.${d[p + 3]}`;
    p += 4;
  } else if (type === 2) {
    const length = d[p++];
    if (!length || p + length > d.length) return null;
    host = decoder.decode(d.subarray(p, p + length));
    p += length;
  } else if (type === 3) {
    if (p + 16 > d.length) return null;
    host = '[';
    for (let i = 0; i < 16; i += 2) host += (i ? ':' : '') + ((d[p + i] << 8) | d[p + i + 1]).toString(16);
    host += ']';
    p += 16;
  } else return null;
  return { cmd, port, host, offset: p };
};

const open = async (hostname, port, timeout = CONNECT_TIMEOUT_MS) => {
  const socket = connect({ hostname, port });
  socket.closed.catch(noop);
  let timer;
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => { timer = setTimeout(reject, timeout, new Error('timeout')); }),
    ]);
    return socket;
  } catch (error) {
    socket.close().catch(noop);
    throw error;
  } finally {
    clearTimeout(timer);
  }
};

const resolveIPv4 = async (host) => {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return host;
  if (host.startsWith('[')) throw new Error('ipv6 target');
  const hit = dnsCache.get(host);
  if (hit && Date.now() < hit.expires) return hit.ip;
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
    cf: { cacheEverything: true, cacheTtl: 300 },
  });
  if (!res.ok) throw new Error('dns failed');
  const ip = (await res.json()).Answer?.find((a) => a.type === 1)?.data;
  if (!ip) throw new Error('no A record');
  remember(dnsCache, host, { ip, expires: Date.now() + DNS_TTL_MS }, 500);
  return ip;
};

const toNat64 = (prefix, ip) => {
  const hex = ip.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).join('');
  return `[${prefix}${hex.slice(0, 4)}:${hex.slice(4)}]`;
};

const loadProxies = async (env) => {
  if (Date.now() < proxyExpires) return proxyCache;
  try {
    proxyCache = (await env.KV?.get(KV_KEY, { type: 'json', cacheTtl: 60 })) ?? PROXY_IPS;
    proxyExpires = Date.now() + PROXY_TTL_MS;
  } catch {
    proxyCache ??= PROXY_IPS;
  }
  return proxyCache;
};

const dialRoute = async (index, host, port, proxies) => {
  if (!index) return open(host, port);
  if (index <= proxies.length) {
    const [ip, proxyPort] = proxies[index - 1].split(':');
    return open(ip, Number(proxyPort));
  }
  return open(toNat64(NAT64_PREFIXES[index - proxies.length - 1], await resolveIPv4(host)), port);
};

const tunnel = async (request, writable, isWeb, env) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  let socket, writer, downlink, proxies;
  let closed = false;
  let ended = false;
  let first = 0;
  let route = 0;
  let tries = 0;
  let replay = [];
  let replaySize = 0;
  let queue = Promise.resolve();

  const routeCount = () => (proxies ? 1 + proxies.length + NAT64_PREFIXES.length : 1);

  const dial = async (host, port) => {
    while (!closed) {
      const count = routeCount();
      if (tries < count) {
        route = (first + tries++) % count;
        try {
          return await dialRoute(route, host, port, proxies);
        } catch {}
      } else if (!proxies) {
        proxies = await loadProxies(env);
      } else break;
    }
    throw new Error('no route');
  };

  const shutdown = async (code = 0) => {
    if (closed) return;
    closed = true;
    socket?.close().catch(noop);
    try {
      if (isWeb) await out.write(encodeTrailer(code));
      await out.close();
    } catch {}
    reader.cancel().catch(noop);
  };
  const fail = () => shutdown(13);
  const enqueue = (task) => (queue = queue.then(task).catch(fail));

  const write = (chunk) => writer.write(chunk).catch(noop);

  const send = (chunk) => {
    if (replay) {
      replay.push(chunk);
      replaySize += chunk.length;
      if (replaySize > MAX_REPLAY) replay = null;
    }
    return write(chunk);
  };

  const pipeDown = async (host, port) => {
    let pad = 2;
    for (;;) {
      let gotData = false;
      try {
        const source = socket.readable.getReader({ mode: 'byob' });
        let view = new Uint8Array(READ_SIZE);
        for (;;) {
          const { done, value } = await source.read(view);
          if (done) break;
          if (!gotData) {
            gotData = true;
            replay = null;
            const key = `${host}:${port}`;
            if (route) remember(goodRoutes, key, route, 1000);
            else goodRoutes.delete(key);
          }
          await out.write(encodeFrame(value, pad));
          pad = 0;
          view = new Uint8Array(value.buffer);
        }
      } catch {}
      if (gotData || closed || !replay || (proxies && tries >= routeCount())) break;
      socket.close().catch(noop);
      let retried = false;
      await enqueue(async () => {
        if (closed || !replay) return;
        socket = await dial(host, port);
        if (closed) return socket.close();
        writer = socket.writable.getWriter();
        for (const chunk of replay) await write(chunk);
        if (ended) await writer.close().catch(noop);
        retried = true;
      });
      if (!retried) break;
    }
    await shutdown();
  };

  const start = async (data) => {
    const header = parseHeader(data);
    if (!header || header.cmd !== 1) throw new Error('bad request');
    const { host, port, offset } = header;
    first = goodRoutes.get(`${host}:${port}`) ?? 0;
    if (first) proxies = await loadProxies(env);
    socket = await dial(host, port);
    if (closed) return socket.close();
    writer = socket.writable.getWriter();
    if (offset < data.length) await send(data.subarray(offset));
    downlink = pipeDown(host, port).catch(fail);
  };

  const forward = (data) => {
    if (!replay) return write(data);
    return enqueue(() => {
      if (closed) return;
      return writer ? send(data) : start(data);
    });
  };

  try {
    let parts = [];
    let size = 0;
    let need = 5;
    while (!closed) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size < need) {
        parts.push(value);
        continue;
      }
      let buf = value;
      if (parts.length) {
        buf = new Uint8Array(size);
        let at = 0;
        for (const part of parts) {
          buf.set(part, at);
          at += part.length;
        }
        buf.set(value, at);
        parts = [];
      }
      let off = 0;
      need = 5;
      while (size - off >= 5) {
        if (buf[off] !== 0) throw new Error('compressed');
        const length = ((buf[off + 1] << 24) | (buf[off + 2] << 16) | (buf[off + 3] << 8) | buf[off + 4]) >>> 0;
        if (length > MAX_FRAME) throw new Error('frame too large');
        if (size - off < 5 + length) {
          need = 5 + length;
          break;
        }
        const stop = off + 5 + length;
        for (let i = off + 5; i < stop; ) {
          if (buf[i++] !== 10) throw new Error('bad message');
          let n = 0;
          let shift = 0;
          let byte;
          do {
            byte = buf[i++];
            n |= (byte & 127) << shift;
            shift += 7;
          } while (byte & 128 && shift < 28);
          if (byte & 128 || i + n > stop) throw new Error('bad message');
          if (n) await forward(buf.subarray(i, i + n));
          i += n;
        }
        off = stop;
      }
      size -= off;
      if (size) parts.push(off ? buf.subarray(off) : buf);
    }
    await enqueue(() => {
      ended = true;
      if (downlink) return writer.close().catch(noop);
    });
    if (downlink) await downlink;
    else await shutdown();
  } catch {
    await fail();
  }
};

const NGINX_HTML = `<!DOCTYPE html>
<html><head><title>Welcome to nginx!</title>
<style>html{color-scheme:light dark}body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif}</style>
</head><body><h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
<p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at <a href="http://nginx.com/">nginx.com</a>.</p>
<p><em>Thank you for using nginx.</em></p></body></html>`;

const confPage = (host) => {
  const query = new URLSearchParams({
    encryption: 'none', security: 'tls', sni: host, fp: 'chrome', alpn: 'h2',
    type: 'grpc', serviceName: SERVICE_NAME, mode: 'gun', authority: host,
  });
  const link = `vless://${UUID}@${host}:443?${query}#Worker-gRPC`.replace(/&/g, '&amp;');
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>کانفیگ</title>
<style>
:root{color-scheme:light;--bg:#f5f6f8;--card:#fff;--text:#0f172a;--muted:#64748b;--border:#e2e8f0;--accent:#2563eb;--accent-h:#1d4ed8;--ring:rgba(37,99,235,.22)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.25rem;background:radial-gradient(900px 360px at 50% -10%,#e6eefc,transparent),var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif}
main{width:min(100%,34rem);padding:1.5rem;background:var(--card);border:1px solid rgba(15,23,42,.07);border-radius:1rem;box-shadow:0 1px 2px rgba(16,24,40,.04),0 16px 40px -24px rgba(16,24,40,.25)}
h1{margin:0 0 1rem;font-size:1.15rem;font-weight:650;letter-spacing:-.01em}
textarea{display:block;width:100%;min-height:9.5rem;margin-bottom:.9rem;padding:.8rem .9rem;resize:vertical;border:1px solid var(--border);border-radius:.75rem;background:#f8fafc;color:inherit;font:13px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace}
textarea:focus{outline:none;border-color:var(--accent);background:#fff;box-shadow:0 0 0 3px var(--ring)}
.row{display:flex;align-items:center;gap:.75rem}
button{padding:.65rem 1.25rem;border:0;border-radius:.7rem;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer;transition:background .15s,transform .05s}
button:hover{background:var(--accent-h)}button:active{transform:translateY(1px)}
button:focus-visible{outline:none;box-shadow:0 0 0 3px var(--ring)}
#status{font-size:.85rem;color:var(--muted)}
</style>
</head><body><main><h1>کانفیگ VLESS gRPC</h1>
<textarea id="link" rows="7" readonly aria-label="کانفیگ">${link}</textarea>
<div class="row"><button id="copy" type="button">کپی کانفیگ</button><span id="status" role="status" aria-live="polite"></span></div>
<script>
document.getElementById('copy').onclick = async () => {
  const link = document.getElementById('link');
  const status = document.getElementById('status');
  try {
    await navigator.clipboard.writeText(link.value);
    status.textContent = 'کپی شد';
  } catch {
    link.select();
    status.textContent = 'متن را دستی کپی کنید';
  }
};
</script></main></body></html>`;
};

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Proxy Admin</title>
<style>
:root{color-scheme:light;--bg:#f5f6f8;--card:#fff;--text:#0f172a;--muted:#64748b;--faint:#94a3b8;--border:#e2e8f0;--border-2:#cbd5e1;--field:#f8fafc;--accent:#2563eb;--accent-h:#1d4ed8;--ring:rgba(37,99,235,.22);--ok:#16a34a;--bad:#dc2626}
*{box-sizing:border-box}
body{margin:0;padding:2.5rem 1rem 3rem;background:radial-gradient(900px 360px at 50% -10%,#e6eefc,transparent),var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:15px;line-height:1.5}
main{width:min(100%,40rem);margin:0 auto;display:grid;gap:1rem}
header{padding:0 .25rem}
header h1{margin:0;font-size:1.2rem;font-weight:650;letter-spacing:-.02em}
.card{background:var(--card);border:1px solid rgba(15,23,42,.07);border-radius:1rem;padding:1.25rem;box-shadow:0 1px 2px rgba(16,24,40,.04),0 14px 34px -24px rgba(16,24,40,.28)}
label,.card-title,.card-head h2{display:block;margin:0 0 .55rem;font-size:.78rem;font-weight:600;color:var(--muted);letter-spacing:.03em;text-transform:uppercase}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.55rem}
.card-head h2{margin:0}
.country-row{display:flex;align-items:center;gap:.65rem}
#flag{width:30px;height:22px;object-fit:cover;border-radius:6px;border:1px solid var(--border);flex:none}
select,textarea{font:inherit;color:var(--text);background:var(--field);border:1px solid var(--border);border-radius:.75rem;transition:border-color .15s,box-shadow .15s,background-color .15s}
select{flex:1;min-width:0;appearance:none;padding:.65rem 2.4rem .65rem .9rem;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' fill='none' stroke='%2364748b' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m4 6 4 4 4-4'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right .85rem center;cursor:pointer}
textarea{display:block;width:100%;min-height:15rem;padding:.8rem .9rem;resize:vertical;font:13px/1.65 ui-monospace,SFMono-Regular,Consolas,monospace}
select:hover,textarea:hover{border-color:var(--border-2)}
select:focus,textarea:focus{outline:none;border-color:var(--accent);background-color:#fff;box-shadow:0 0 0 3px var(--ring)}
.meter{margin-top:1rem}
progress{display:block;width:100%;height:6px;border:0;border-radius:999px;overflow:hidden;background:#e2e8f0;appearance:none}
progress::-webkit-progress-bar{background:#e2e8f0;border-radius:999px}
progress::-webkit-progress-value{background:var(--accent);border-radius:999px;transition:width .2s ease}
progress::-moz-progress-bar{background:var(--accent);border-radius:999px}
#status{margin:.75rem 0 0;font-size:.85rem;color:var(--muted)}
#status:empty{display:none}
#status[data-tone=ok]{color:var(--ok)}
#status[data-tone=bad]{color:var(--bad)}
button{font:inherit;font-size:.875rem;font-weight:600;padding:.5rem 1.1rem;border:0;border-radius:.65rem;background:var(--accent);color:#fff;cursor:pointer;transition:background .15s,opacity .15s,transform .05s}
button:hover{background:var(--accent-h)}
button:active{transform:translateY(1px)}
button:focus-visible{outline:none;box-shadow:0 0 0 3px var(--ring)}
button:disabled{opacity:.6;cursor:default;transform:none}
table{width:100%;border-collapse:collapse;font-size:.875rem}
th{padding:0 .5rem .5rem;font-size:.72rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);text-align:left;border-bottom:1px solid var(--border)}
td{padding:.6rem .5rem;border-bottom:1px solid #f1f5f9}
tbody tr:last-child td{border-bottom:0}
th:last-child,td:last-child{text-align:right}
th:first-child,td:first-child{width:3rem;padding-left:0;color:var(--faint)}
td:nth-child(2){font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.82rem}
.ping{display:inline-block;padding:.12rem .5rem;border-radius:999px;font-size:.78rem;font-weight:600;font-variant-numeric:tabular-nums}
.ping.fast{color:#15803d;background:#dcfce7}.ping.mid{color:#b45309;background:#fef3c7}.ping.slow{color:#c2410c;background:#ffedd5}
[hidden]{display:none!important}
@media (max-width:480px){body{padding:1.25rem .75rem 2rem}.card{padding:1rem}}
</style>
</head><body><main>
<header><h1>Proxy Admin</h1></header>
<section class="card">
<label for="country">Country</label>
<div class="country-row"><img id="flag" alt="" hidden><select id="country"><option value="">Select country</option></select></div>
<div class="meter" id="meter" hidden><progress id="bar" value="0" max="1" aria-label="Test progress"></progress></div>
<p id="status" role="status" aria-live="polite"></p>
</section>
<section class="card">
<div class="card-head"><h2 id="proxies-label">Proxy IPs</h2><button id="save" type="button">Save</button></div>
<textarea id="proxies" rows="8" spellcheck="false" autocapitalize="off" autocomplete="off" aria-labelledby="proxies-label" placeholder="IP:Port — one per line"></textarea>
</section>
<section class="card" id="results" hidden>
<h2 class="card-title">Test results</h2>
<table><thead><tr><th>#</th><th>IP:Port</th><th>Ping</th></tr></thead><tbody id="rows"></tbody></table>
</section>
</main>
<script>
const MAX = 10;
const NL = String.fromCharCode(10);
const $ = (id) => document.getElementById(id);
const names = new Intl.DisplayNames(['en'], { type: 'region' });
const codes = 'AE AF AR AT AU BE BG BH BR CA CH CL CN CO CZ DE DK EG ES FI FR GB GE GR HK HR HU ID IE IL IN IQ IR IS IT JP KE KR KW KZ LB MX MY NG NL NO NZ OM PE PH PK PL PT QA RO RS RU SA SE SG TH TR TW UA US VN ZA'.split(' ');
codes.sort((a, b) => names.of(a).localeCompare(names.of(b), 'en')).forEach((c) => $('country').add(new Option(names.of(c), c)));
let results = [], run = 0;

const say = (text = '', tone = '') => {
  $('status').textContent = text;
  $('status').dataset.tone = tone;
};

const meter = (show, value = 0) => {
  $('meter').hidden = !show;
  $('bar').value = value;
};

const api = async (path, options) => {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(res.status);
  return res.json();
};

const CACHE_KEY = 'admin_state';
const CACHE_TTL = 120000;
const validCode = (c) => typeof c === 'string' && /^[A-Z]{2}$/.test(c);
const readCache = () => {
  try {
    const state = JSON.parse(localStorage.getItem(CACHE_KEY));
    return state && typeof state === 'object' ? state : {};
  } catch { return {}; }
};
const writeCache = (state, pending) => {
  try { localStorage.setItem(CACHE_KEY, JSON.stringify({ ...state, savedAt: Date.now(), pending })); } catch {}
};
const cachedList = (state) => Array.isArray(state.proxies) ? state.proxies.filter((a) => typeof a === 'string') : [];

const showCountry = (cc) => {
  if (!validCode(cc)) {
    $('country').value = '';
    $('flag').hidden = true;
    $('flag').removeAttribute('src');
    return;
  }
  if (!$('country').querySelector('option[value="' + cc + '"]')) $('country').add(new Option(names.of(cc), cc));
  $('country').value = cc;
  $('flag').onerror = () => { $('flag').hidden = true; };
  $('flag').src = 'https://flagcdn.com/w80/' + cc.toLowerCase() + '.png';
  $('flag').alt = names.of(cc);
  $('flag').hidden = false;
};

const saveCountry = async (country) => {
  try {
    const saved = await api('/admin/country', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ country }) });
    writeCache({ country: validCode(saved.code) ? saved.code : '', proxies: $('proxies').value.split(NL).map((s) => s.trim()).filter(Boolean) }, true);
    return saved;
  } catch { return null; }
};

const save = async () => {
  const list = $('proxies').value.split(NL).map((s) => s.trim()).filter(Boolean);
  const country = $('country').value;
  $('save').disabled = true;
  try {
    const state = await api('/admin/proxies', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proxies: list, country }) });
    writeCache({ proxies: list, country: validCode(state?.country?.code) ? state.country.code : country }, true);
    say('Saved', 'ok');
  } catch {
    say("Couldn't save. Check the IP:Port list and KV binding.", 'bad');
  } finally {
    $('save').disabled = false;
  }
};

const render = () => {
  results.sort((a, b) => a.ping - b.ping);
  $('results').hidden = !results.length;
  $('rows').replaceChildren(...results.map((r, i) => {
    const tr = document.createElement('tr');
    tr.insertCell().textContent = i + 1;
    tr.insertCell().textContent = r.address;
    const cell = tr.insertCell();
    const pill = document.createElement('span');
    pill.className = 'ping ' + (r.ping < 100 ? 'fast' : r.ping < 250 ? 'mid' : 'slow');
    pill.textContent = r.ping + ' ms';
    cell.append(pill);
    return tr;
  }));
};

$('save').onclick = save;

$('country').onchange = async () => {
  const id = ++run;
  const cc = $('country').value;
  results = [];
  render();
  showCountry(cc);
  const savingCountry = saveCountry(cc);
  if (!cc) {
    meter(false);
    say();
    await savingCountry;
    return;
  }
  meter(true, 0);
  say('Loading…');
  try {
    const list = await api('/admin/list?cc=' + cc);
    if (id !== run) return;
    if (!list.length) {
      meter(false);
      say('No proxies listed for this country', 'bad');
      return;
    }
    let next = 0, done = 0;
    await Promise.all(Array.from({ length: 10 }, async () => {
      while (next < list.length && id === run) {
        const address = list[next++];
        const ping = await api('/admin/ping?address=' + address).catch(() => null);
        if (id !== run) return;
        if (ping !== null) {
          results.push({ address, ping });
          render();
        }
        $('bar').value = ++done / list.length;
        say(done + ' / ' + list.length + ' tested · ' + results.length + ' working');
      }
    }));
    if (id !== run) return;
    meter(false);
    if (!results.length) return say('No working IP found. Previous list kept.', 'bad');
    $('proxies').value = results.slice(0, MAX).map((r) => r.address).join(NL);
    await save();
  } catch {
    if (id !== run) return;
    meter(false);
    say("Couldn't load this country's list", 'bad');
  }
};

const cached = readCache();
const cachedCc = validCode(cached.country) ? cached.country : '';
const pending = cached.pending === true && Date.now() - Number(cached.savedAt) < CACHE_TTL;
if (typeof cached.pending === 'boolean') {
  $('proxies').value = cachedList(cached).join(NL);
  showCountry(cachedCc);
}

api('/admin/state').then((server) => {
  if (run) return;
  const serverCc = validCode(server.country?.code) ? server.country.code : '';
  const serverProxies = Array.isArray(server.proxies) ? server.proxies : [];
  if (pending) {
    if (serverCc === cachedCc && serverProxies.join(NL) === cachedList(cached).join(NL)) writeCache({ country: serverCc, proxies: serverProxies }, false);
    return;
  }
  $('proxies').value = serverProxies.join(NL);
  showCountry(serverCc);
  if (server.kv === false) say('KV binding is missing — saving is disabled', 'bad');
  else writeCache({ country: serverCc, proxies: serverProxies }, false);
}).catch(() => {
  if (!run && typeof cached.pending !== 'boolean') say("Couldn't load saved settings", 'bad');
});
</script></body></html>`;

const NO_STORE = { 'cache-control': 'no-store' };
const json = (data) => Response.json(data, { headers: NO_STORE });
const status = (code) => new Response(null, { status: code });
const html = (body, cache = 'no-store') => new Response(body, { headers: { 'content-type': HTML_TYPE, 'cache-control': cache } });
const validCountry = (code) => /^[A-Z]{2}$/.test(code);
const isJson = (request) => request.headers.get('content-type')?.startsWith('application/json');

const countryInfo = (value) => {
  const code = typeof value === 'string' ? value.trim().toUpperCase() : '';
  if (!validCountry(code)) return { code: '', name: '' };
  let name = code;
  try {
    regionNames ??= new Intl.DisplayNames(['en'], { type: 'region' });
    name = regionNames.of(code) || code;
  } catch {}
  return { code, name };
};

const savedProxies = async (env) => (await env.KV?.get(KV_KEY, { type: 'json' }).catch(() => null)) ?? PROXY_IPS;
const savedCountry = async (env) => countryInfo(await env.KV?.get(KV_COUNTRY_KEY).catch(() => null));
const putCountry = (env, code) => (code ? env.KV.put(KV_COUNTRY_KEY, code) : env.KV.delete(KV_COUNTRY_KEY));

const admin = async (request, { pathname, searchParams }, env) => {
  const { method } = request;

  if (pathname === '/admin/proxies') {
    if (method === 'GET') return json(await savedProxies(env));
    if (method !== 'POST' || !isJson(request)) return status(405);
    if (!env.KV) return status(503);
    const body = await request.json().catch(() => null);
    const isList = Array.isArray(body);
    const list = isList ? body : body?.proxies;
    const raw = isList ? undefined : body?.country;
    const code = typeof raw === 'string' ? raw.toUpperCase() : raw;
    if (!Array.isArray(list) || !list.length || list.length > MAX_PROXIES || !list.every((a) => typeof a === 'string' && ADDRESS.test(a))) return status(400);
    if (code !== undefined && code !== '' && !(typeof code === 'string' && validCountry(code))) return status(400);
    await env.KV.put(KV_KEY, JSON.stringify(list));
    proxyCache = list;
    proxyExpires = Date.now() + PROXY_TTL_MS;
    if (code !== undefined) await putCountry(env, code);
    return json({ proxies: list, country: code === undefined ? await savedCountry(env) : countryInfo(code) });
  }
  if (pathname === '/admin/country') {
    if (method === 'GET') return json(await savedCountry(env));
    if (method !== 'POST' || !isJson(request)) return status(405);
    if (!env.KV) return status(503);
    const body = await request.json().catch(() => null);
    const code = typeof body?.country === 'string' ? body.country.toUpperCase() : null;
    if (code === null || (code !== '' && !validCountry(code))) return status(400);
    await putCountry(env, code);
    return json(countryInfo(code));
  }
  if (method !== 'GET') return status(405);
  if (pathname === '/admin') return html(ADMIN_HTML);
  if (pathname === '/admin/state') {
    const [proxies, country] = await Promise.all([savedProxies(env), savedCountry(env)]);
    return json({ proxies, country, kv: !!env.KV });
  }
  if (pathname === '/admin/list') {
    const code = searchParams.get('cc')?.toUpperCase();
    if (!code || !validCountry(code)) return status(400);
    const res = await fetch(`${PROXY_LIST_URL}${code}.txt`, { cf: { cacheEverything: true, cacheTtl: 300 } });
    if (!res.ok) return status(res.status);
    const list = new Set();
    for (const line of (await res.text()).split('\n')) {
      const [ip, port = '443'] = line.trim().split(/[:\s]+/);
      const address = `${ip}:${port}`;
      if (ADDRESS.test(address)) list.add(address);
    }
    return json([...list]);
  }
  if (pathname === '/admin/ping') {
    const match = searchParams.get('address')?.match(ADDRESS);
    if (!match) return status(400);
    const started = Date.now();
    try {
      const socket = await open(match[1], Number(match[2]), PING_TIMEOUT_MS);
      const ping = Date.now() - started;
      socket.close().catch(noop);
      return json(ping);
    } catch {
      return json(null);
    }
  }
  return status(404);
};

export default {
  fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;
    if (request.method === 'POST' && PATHS.has(pathname)) {
      const type = request.headers.get('content-type') || '';
      if (!request.body || !type.startsWith('application/grpc')) return status(404);
      const { readable, writable } = new IdentityTransformStream();
      ctx.waitUntil(tunnel(request, writable, type.startsWith('application/grpc-web'), env));
      return new Response(readable, { headers: { 'content-type': type, 'cache-control': 'no-store' } });
    }
    if (pathname === '/admin' || pathname.startsWith('/admin/')) return admin(request, url, env);
    if (request.method === 'GET') {
      if (pathname === '/') return html(NGINX_HTML, 'public, max-age=86400');
      if (pathname === `/${UUID}`) return html(confPage(url.hostname));
    }
    return status(404);
  },
};
