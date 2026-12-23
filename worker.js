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
const KV_KEY = 'proxy_ips';
const MAX_PROXIES = 10;
const MAX_REPLAY = 1 << 16;
const MAX_FRAME = 1 << 20;
const READ_SIZE = 1 << 16;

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
<style>:root{color-scheme:light dark}body{max-width:35em;margin:2em auto;padding:0 1em;font-family:Tahoma,sans-serif}textarea{box-sizing:border-box;width:100%;direction:ltr}button{padding:.6em 1.5em;font:inherit}</style>
</head><body><h1>کانفیگ VLESS gRPC</h1>
<textarea id="link" rows="7" readonly aria-label="کانفیگ">${link}</textarea>
<button id="copy" type="button">کپی کانفیگ</button> <span id="status" role="status"></span>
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
</script></body></html>`;
};

const USER_ID = Uint8Array.from(UUID.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
const PATHS = new Set([`/${SERVICE_NAME}/Tun`, `/${SERVICE_NAME}/TunMulti`]);
const HTML_TYPE = 'text/html; charset=utf-8';
const decoder = new TextDecoder();
const encoder = new TextEncoder();

const concat = (parts, size) => {
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const encodeFrame = (data, pad) => {
  const size = data.length + pad;
  let n = 1;
  for (let v = size; v >= 128; v >>>= 7) n++;
  const out = new Uint8Array(6 + n + size);
  new DataView(out.buffer).setUint32(1, 1 + n + size);
  out[5] = 10;
  let i = 6, v = size;
  for (; v >= 128; v >>>= 7) out[i++] = v | 128;
  out[i++] = v;
  out.set(data, i + pad);
  return out;
};

const encodeTrailer = (code) => {
  const text = encoder.encode(`grpc-status:${code}\r\n`);
  return Uint8Array.of(0x80, 0, 0, 0, text.length, ...text);
};

function* decodeMessage(msg) {
  for (let i = 0; i < msg.length; ) {
    if (msg[i++] !== 10) throw new Error('bad message');
    let n = 0, shift = 0, b;
    do { b = msg[i++]; n |= (b & 127) << shift; shift += 7; } while (b & 128 && shift < 28);
    if (b & 128 || i + n > msg.length) throw new Error('bad message');
    if (n) yield msg.subarray(i, i + n);
    i += n;
  }
}

const parseHeader = (d) => {
  if (d.length < 22 || d[0] !== 0 || !USER_ID.every((b, i) => d[i + 1] === b)) return null;
  let p = 18 + d[17];
  if (p + 4 > d.length) return null;
  const cmd = d[p], port = (d[p + 1] << 8) | d[p + 2], type = d[p + 3];
  p += 4;
  let host;
  if (type === 1) {
    if (p + 4 > d.length) return null;
    host = d.subarray(p, p + 4).join('.');
    p += 4;
  } else if (type === 2) {
    const len = d[p++];
    if (!len || p + len > d.length) return null;
    host = decoder.decode(d.subarray(p, p + len));
    p += len;
  } else if (type === 3) {
    if (p + 16 > d.length) return null;
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((d[p + i] << 8) | d[p + i + 1]).toString(16));
    host = `[${g.join(':')}]`;
    p += 16;
  } else return null;
  return { cmd, port, host, offset: p };
};

const open = async (hostname, port, timeout = CONNECT_TIMEOUT_MS) => {
  const socket = connect({ hostname, port });
  socket.closed.catch(() => {});
  let timer;
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => { timer = setTimeout(reject, timeout, new Error('timeout')); }),
    ]);
    return socket;
  } catch (err) {
    socket.close().catch(() => {});
    throw err;
  } finally {
    clearTimeout(timer);
  }
};

const resolveIPv4 = async (host) => {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return host;
  if (host.startsWith('[')) throw new Error('ipv6 target');
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
    cf: { cacheEverything: true, cacheTtl: 300 },
  });
  if (!res.ok) throw new Error('dns failed');
  const ip = (await res.json()).Answer?.find((a) => a.type === 1)?.data;
  if (!ip) throw new Error('no A record');
  return ip;
};

const toNat64 = (prefix, ip) => {
  const hex = ip.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).join('');
  return `[${prefix}${hex.slice(0, 4)}:${hex.slice(4)}]`;
};

const savedProxies = async (env) =>
  (await env.KV?.get(KV_KEY, { type: 'json', cacheTtl: 60 }).catch(() => null)) ?? PROXY_IPS;

const buildRoutes = async (env) => [
  (host, port) => open(host, port),
  ...(await savedProxies(env)).map((address) => {
    const [ip, port] = address.split(':');
    return () => open(ip, Number(port));
  }),
  ...NAT64_PREFIXES.map((prefix) => async (host, port) => open(toNat64(prefix, await resolveIPv4(host)), port)),
];

const goodRoutes = new Map();

const tunnel = async (request, writable, isWeb, env) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  let socket, writer, downlink, closed = false, ended = false, first = 0, route = 0, tries = 0;
  let replay = [], replaySize = 0;
  let routes = [(host, port) => open(host, port)], expanded = false;
  let queue = Promise.resolve();

  const expand = async () => {
    routes = await buildRoutes(env);
    expanded = true;
  };

  const dial = async (host, port) => {
    while (!closed) {
      if (tries < routes.length) {
        route = (first + tries++) % routes.length;
        try {
          return await routes[route](host, port);
        } catch {}
      } else if (!expanded) {
        await expand();
      } else break;
    }
    throw new Error('no route');
  };

  const shutdown = async (code = 0) => {
    if (closed) return;
    closed = true;
    socket?.close().catch(() => {});
    try {
      if (isWeb) await out.write(encodeTrailer(code));
      await out.close();
    } catch {}
    reader.cancel().catch(() => {});
  };
  const fail = () => shutdown(13);
  const enqueue = (task) => (queue = queue.then(task).catch(fail));

  const write = (chunk) => writer.write(chunk).catch(() => {});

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
      let view = new Uint8Array(READ_SIZE);
      let gotData = false;
      try {
        const source = socket.readable.getReader({ mode: 'byob' });
        for (;;) {
          const { done, value } = await source.read(view);
          if (done) break;
          if (!gotData) {
            if (goodRoutes.size >= 1000) goodRoutes.clear();
            goodRoutes.set(`${host}:${port}`, route);
          }
          gotData = true;
          replay = null;
          await out.write(encodeFrame(value, pad));
          pad = 0;
          view = new Uint8Array(value.buffer);
        }
      } catch {}
      if (gotData || closed || !replay || (expanded && tries >= routes.length)) break;
      socket.close().catch(() => {});
      let retried = false;
      await enqueue(async () => {
        if (closed || !replay) return;
        socket = await dial(host, port);
        if (closed) return socket.close();
        writer = socket.writable.getWriter();
        for (const chunk of replay) await write(chunk);
        if (ended) await writer.close().catch(() => {});
        retried = true;
      });
      if (!retried) break;
    }
    await shutdown();
  };

  const start = async (data) => {
    const h = parseHeader(data);
    if (!h || h.cmd !== 1) throw new Error('bad request');
    first = goodRoutes.get(`${h.host}:${h.port}`) ?? 0;
    if (first) await expand();
    socket = await dial(h.host, h.port);
    if (closed) return socket.close();
    writer = socket.writable.getWriter();
    if (h.offset < data.length) await send(data.subarray(h.offset));
    downlink = pipeDown(h.host, h.port).catch(fail);
  };

  const forward = (data) => {
    if (!replay) return write(data);
    return enqueue(() => {
      if (closed) return;
      return writer ? send(data) : start(data);
    });
  };

  try {
    const parts = [];
    let size = 0, need = 5;
    while (!closed) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      size += value.length;
      if (size < need) continue;
      const buf = parts.length === 1 ? value : concat(parts, size);
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let off = 0;
      need = 5;
      while (size - off >= 5) {
        if (buf[off] !== 0) throw new Error('compressed');
        const len = view.getUint32(off + 1);
        if (len > MAX_FRAME) throw new Error('frame too large');
        if (size - off < 5 + len) {
          need = 5 + len;
          break;
        }
        for (const data of decodeMessage(buf.subarray(off + 5, off + 5 + len))) await forward(data);
        off += 5 + len;
      }
      parts.length = 0;
      size -= off;
      if (size) parts.push(buf.subarray(off));
    }
    if (downlink) {
      ended = true;
      await writer.close().catch(() => {});
      await downlink;
    } else {
      await shutdown();
    }
  } catch {
    await fail();
  }
};

const PING_TIMEOUT_MS = 2000;
const PROXY_LIST_URL = 'https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/';
const ADDRESS = /^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/;

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>پنل Proxy IP</title>
<style>
:root{color-scheme:light dark;--bg:#f1f5f9;--card:#fff;--line:#cbd5e1;--accent:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;--line:#334155}}
*{box-sizing:border-box}
body{max-width:42em;margin:0 auto;padding:1em;background:var(--bg);font-family:Tahoma,sans-serif}
section{background:var(--card);border:1px solid var(--line);border-radius:1em;padding:1em;margin-bottom:1em}
h1{font-size:1.4em}h2{font-size:1em;margin-top:0}
.row{display:flex;gap:.75em;align-items:center}
select,textarea,button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:.6em;padding:.6em}
select{flex:1}textarea{width:100%;direction:ltr;font-family:monospace}
button{background:var(--accent);border-color:var(--accent);color:#fff;cursor:pointer}
progress{width:100%;accent-color:var(--accent)}
#flag{width:40px;border-radius:4px}
table{width:100%;border-collapse:collapse}td,th{padding:.5em;border-bottom:1px solid var(--line);text-align:start}
td:nth-child(2){direction:ltr;text-align:right;font-family:monospace}
.fast{color:#16a34a}.mid{color:#ca8a04}.slow{color:#ea580c}
</style>
</head><body><h1>پنل مدیریت Proxy IP</h1>
<section>
<div class="row"><img id="flag" alt="" hidden><select id="country" aria-label="کشور"><option value="">انتخاب کشور</option></select></div>
<p id="status" role="status"></p>
<progress id="bar" value="0" max="1" aria-label="پیشرفت تست"></progress>
</section>
<section>
<h2>Proxy IP (از بهترین به بدترین)</h2>
<textarea id="proxies" rows="10" aria-label="Proxy IP"></textarea>
<button id="save" type="button">ذخیره</button>
</section>
<section>
<h2>نتایج تست</h2>
<table><thead><tr><th>رتبه</th><th>IP:Port</th><th>پینگ</th></tr></thead><tbody id="rows"></tbody></table>
</section>
<script>
const MAX = 10;
const NL = String.fromCharCode(10);
const $ = (id) => document.getElementById(id);
const names = new Intl.DisplayNames(['fa'], { type: 'region' });
const emoji = (c) => String.fromCodePoint(...Array.from(c, (x) => 127397 + x.charCodeAt(0)));
const codes = 'AE AF AR AT AU BE BG BH BR CA CH CL CN CO CZ DE DK EG ES FI FR GB GE GR HK HR HU ID IE IL IN IQ IR IS IT JP KE KR KW KZ LB MX MY NG NL NO NZ OM PE PH PK PL PT QA RO RS RU SA SE SG TH TR TW UA US VN ZA'.split(' ');
codes.sort((a, b) => names.of(a).localeCompare(names.of(b), 'fa')).forEach((c) => $('country').add(new Option(emoji(c) + ' ' + names.of(c), c)));
let results = [], run = 0;

const say = (text) => { $('status').textContent = text; };

const api = async (path, options) => {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(res.status);
  return res.json();
};

const save = async () => {
  const list = $('proxies').value.split(NL).map((s) => s.trim()).filter(Boolean);
  try {
    await api('/admin/proxies', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(list) });
    say('ذخیره شد (تا حدود یک دقیقه اعمال می‌شود)');
  } catch {
    say('ذخیره نشد؛ قالب IP:Port، حداکثر ' + MAX + ' خط و اتصال KV را بررسی کنید');
  }
};

const render = () => {
  results.sort((a, b) => a.ping - b.ping);
  $('rows').replaceChildren(...results.map((r, i) => {
    const tr = document.createElement('tr');
    tr.insertCell().textContent = i + 1;
    tr.insertCell().textContent = r.address;
    const cell = tr.insertCell();
    cell.textContent = r.ping + ' ms';
    cell.className = r.ping < 100 ? 'fast' : r.ping < 250 ? 'mid' : 'slow';
    return tr;
  }));
};

$('save').onclick = save;

$('country').onchange = async () => {
  const id = ++run;
  const cc = $('country').value;
  results = [];
  render();
  $('bar').value = 0;
  $('flag').hidden = !cc;
  if (!cc) return;
  $('flag').src = 'https://flagcdn.com/w80/' + cc.toLowerCase() + '.png';
  say('دریافت لیست...');
  try {
    const list = await api('/admin/list?cc=' + cc);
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
        say(done + ' / ' + list.length + ' - سالم: ' + results.length);
      }
    }));
    if (id !== run) return;
    if (!results.length) return say('آی‌پی سالمی پیدا نشد؛ لیست قبلی حفظ شد');
    $('proxies').value = results.slice(0, MAX).map((r) => r.address).join(NL);
    await save();
  } catch {
    if (id === run) say('لیست این کشور در دسترس نیست');
  }
};

api('/admin/proxies').then((list) => {
  if (!run) $('proxies').value = list.join(NL);
}).catch(() => say('خواندن لیست ذخیره‌شده ناموفق بود'));
</script></body></html>`;

const admin = async (request, { pathname, searchParams }, env) => {
  const noStore = { 'cache-control': 'no-store' };
  const json = (data) => Response.json(data, { headers: noStore });
  const fail = (status) => new Response(null, { status });

  if (pathname === '/admin/proxies') {
    if (request.method === 'GET') return json(await savedProxies(env));
    if (request.method !== 'POST' || !request.headers.get('content-type')?.startsWith('application/json')) return fail(405);
    if (!env.KV) return fail(503);
    const list = await request.json().catch(() => null);
    if (!Array.isArray(list) || !list.length || list.length > MAX_PROXIES || !list.every((a) => typeof a === 'string' && ADDRESS.test(a))) return fail(400);
    await env.KV.put(KV_KEY, JSON.stringify(list));
    return json(list);
  }
  if (request.method !== 'GET') return fail(405);
  if (pathname === '/admin') {
    return new Response(ADMIN_HTML, { headers: { 'content-type': HTML_TYPE, ...noStore } });
  }
  if (pathname === '/admin/list') {
    const cc = searchParams.get('cc')?.toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return fail(400);
    const res = await fetch(`${PROXY_LIST_URL}${cc}.txt`, { cf: { cacheEverything: true, cacheTtl: 300 } });
    if (!res.ok) return fail(res.status);
    const list = (await res.text()).split('\n').flatMap((line) => {
      const [ip, port = '443'] = line.trim().split(/[:\s]+/);
      const address = `${ip}:${port}`;
      return ADDRESS.test(address) ? [address] : [];
    });
    return json([...new Set(list)]);
  }
  if (pathname === '/admin/ping') {
    const match = searchParams.get('address')?.match(ADDRESS);
    if (!match) return fail(400);
    const start = Date.now();
    try {
      const socket = await open(match[1], Number(match[2]), PING_TIMEOUT_MS);
      const ping = Date.now() - start;
      socket.close().catch(() => {});
      return json(ping);
    } catch {
      return json(null);
    }
  }
  return fail(404);
};

export default {
  fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname, hostname } = url;
    if (pathname === '/admin' || pathname.startsWith('/admin/')) return admin(request, url, env);
    if (request.method === 'GET') {
      if (pathname === '/') {
        return new Response(NGINX_HTML, { headers: { 'content-type': HTML_TYPE, 'cache-control': 'public, max-age=86400' } });
      }
      if (pathname === `/${UUID}`) {
        return new Response(confPage(hostname), { headers: { 'content-type': HTML_TYPE, 'cache-control': 'no-store' } });
      }
    }
    const type = request.headers.get('content-type') || '';
    if (request.method !== 'POST' || !request.body || !type.startsWith('application/grpc') || !PATHS.has(pathname)) {
      return new Response(null, { status: 404 });
    }
    const { readable, writable } = new IdentityTransformStream();
    ctx.waitUntil(tunnel(request, writable, type.startsWith('application/grpc-web'), env));
    return new Response(readable, { headers: { 'content-type': type, 'cache-control': 'no-store' } });
  },
};
