import { connect } from 'cloudflare:sockets';

const UUID = '00000000-0000-4000-8000-000000000000';
const SERVICE_NAME = 'grpc';
const PROXY_IPS = ['104.168.76.144:443'];
const NAT64_PREFIXES = ['2a00:1098:2b::', '2a00:1098:2c:1::', '2a01:4f8:c2c:123f:64::', '2a01:4f9:c010:3f02:64::'];
const CONNECT_TIMEOUT_MS = 3000;
const PING_TIMEOUT_MS = 2000;
const KV_KEY = 'proxy_ips';
const KV_COUNTRY_KEY = 'proxy_country';
const KV_RULES_KEY = 'proxy_rules';
const MAX_RULES = 20;
const KV_ADS_KEY = 'block_ads';
const ADS = new Set(['doubleclick.net','googlesyndication.com','googleadservices.com','adservice.google.com','2mdn.net','adnxs.com','appnexus.com','adsrvr.org','adform.net','amazon-adsystem.com','criteo.com','criteo.net','taboola.com','outbrain.com','pubmatic.com','rubiconproject.com','openx.net','smartadserver.com','advertising.com','media.net','bidswitch.net','casalemedia.com']);
const MAX_PROXIES = 10;
const MAX_REPLAY = 1 << 16;
const MAX_FRAME = 1 << 20;
const READ_SIZE = 1 << 16;
const CONFIG_TTL_MS = 60000;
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

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const toNumber = (ip) => ip.split('.').reduce((total, part) => total * 256 + Number(part), 0);

const parsePattern = (pattern) => {
  if (typeof pattern !== 'string' || pattern.length > 253) return null;
  const text = pattern.trim().toLowerCase();
  const [ip, bits, ...extra] = text.split('/');
  if (IPV4.test(ip) && !extra.length) {
    if (bits !== undefined && !/^(\d|[12]\d|3[0-2])$/.test(bits)) return null;
    const size = 2 ** (32 - Number(bits ?? 32));
    const low = Math.floor(toNumber(ip) / size) * size;
    return { low, high: low + size - 1 };
  }
  const [from, to, ...rest] = text.split('-');
  if (IPV4.test(from) && IPV4.test(to) && !rest.length) {
    const low = toNumber(from);
    const high = toNumber(to);
    return low <= high ? { low, high } : null;
  }
  const domain = text.replace(/^\*?\.?/, '');
  return /^(?=.*[a-z])[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(domain) ? { domain } : null;
};

const splitPatterns = (text) => text
  .replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '')
  .replace(/\s*-\s*/g, '-')
  .split(/[\s,;\u060c\u061b]+/)
  .map((item) => item.replace(/\.$/, ''))
  .filter(Boolean);

const parsePatterns = (text) => {
  if (typeof text !== 'string' || text.length > 2000) return null;
  const matchers = splitPatterns(text).map(parsePattern);
  return matchers.length && matchers.every(Boolean) ? matchers : null;
};

const matchRule = (host, rules) => {
  const name = host.toLowerCase().replace(/\.$/, '');
  const number = IPV4.test(name) ? toNumber(name) : null;
  return rules.find(({ domain, low, high }) => (domain
    ? name === domain || name.endsWith(`.${domain}`)
    : number !== null && number >= low && number <= high));
};

const isAd = (host) => {
  let name = host.toLowerCase().replace(/\.$/, '');
  for (;;) {
    if (ADS.has(name)) return true;
    const dot = name.indexOf('.');
    if (dot < 0) return false;
    name = name.slice(dot + 1);
  }
};

const kvCache = (key, fallback, parse = (value) => value) => {
  let value;
  let expires = 0;
  const set = (raw) => {
    value = parse(raw ?? fallback);
    expires = Date.now() + CONFIG_TTL_MS;
  };
  const load = async (env) => {
    if (Date.now() < expires) return value;
    try {
      set(await env.KV?.get(key, { type: 'json', cacheTtl: 60 }));
    } catch {
      value ??= parse(fallback);
    }
    return value;
  };
  return { load, set };
};

const proxyStore = kvCache(KV_KEY, PROXY_IPS);
const ruleStore = kvCache(KV_RULES_KEY, [], (list) => list.flatMap(({ pattern, proxies }) => (parsePatterns(pattern) ?? []).map((matcher) => ({ ...matcher, proxies }))));

const adStore = kvCache(KV_ADS_KEY, false);

const dialRoute = async (route, host, port) => {
  if (!route) return open(host, port);
  if (route.endsWith('::')) return open(toNat64(route, await resolveIPv4(host)), port);
  const [ip, proxyPort] = route.split(':');
  return open(ip, Number(proxyPort));
};

const tunnel = async (request, writable, isWeb, env) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  let socket, writer, downlink, cacheKey;
  let routes = [''];
  let expanded = false;
  let closed = false;
  let ended = false;
  let first = 0;
  let route = '';
  let tries = 0;
  let replay = [];
  let replaySize = 0;
  let queue = Promise.resolve();

  const expand = async () => {
    routes = ['', ...(await proxyStore.load(env)), ...NAT64_PREFIXES];
    expanded = true;
  };

  const dial = async (host, port) => {
    while (!closed) {
      if (tries < routes.length) {
        route = routes[(first + tries++) % routes.length];
        try {
          return await dialRoute(route, host, port);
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
            if (route) remember(goodRoutes, cacheKey, route, 1000);
            else goodRoutes.delete(cacheKey);
          }
          await out.write(encodeFrame(value, pad));
          pad = 0;
          view = new Uint8Array(value.buffer);
        }
      } catch {}
      if (gotData || closed || !replay || (expanded && tries >= routes.length)) break;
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
    if (isAd(host) && await adStore.load(env)) return shutdown();
    const rule = matchRule(host, await ruleStore.load(env));
    cacheKey = `${rule ? 'rule' : 'default'}|${host}:${port}`;
    const known = goodRoutes.get(cacheKey);
    if (rule) {
      routes = [...rule.proxies, '', ...NAT64_PREFIXES];
      expanded = true;
    } else if (known) await expand();
    first = Math.max(0, routes.indexOf(known));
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
:root{color-scheme:light;--bg:#f4f5f7;--card:#fff;--field:#f8fafc;--text:#111827;--muted:#6b7280;--line:#e5e7eb;--accent:#2563eb;--ok:#15803d;--mid:#b45309;--bad:#dc2626}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;padding:2rem 1rem;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
#app{width:min(100%,56rem);margin:0 auto;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.75rem;align-items:start}
.column{display:grid;gap:.75rem}
.wide{grid-column:1/-1}
@media (max-width:640px){#app{grid-template-columns:minmax(0,1fr)}}
.card.toggle{display:flex;align-items:center;justify-content:space-between;cursor:pointer}
.toggle input{appearance:none;width:2.6rem;height:1.5rem;padding:0;border:0;border-radius:1rem;background:#cbd5e1;cursor:pointer;transition:background .15s}
.toggle input::before{content:"";display:block;width:1.2rem;height:1.2rem;margin:.15rem;border-radius:50%;background:#fff;transition:transform .15s}
.toggle input:checked{background:var(--accent)}
.toggle input:checked::before{transform:translateX(1.1rem)}
.toggle input:disabled{opacity:.5}
.card{display:grid;gap:.6rem;padding:1rem;background:var(--card);border:1px solid var(--line);border-radius:1rem}
footer{display:flex;align-items:center;justify-content:flex-end;gap:1rem}
input,textarea,summary,button{font:inherit;border-radius:.6rem}
input,textarea,summary{width:100%;min-width:0;height:2.5rem;padding:0 .7rem;background:var(--field);color:var(--text);border:1px solid var(--line)}
textarea{height:auto;min-height:12rem;padding:.7rem;resize:vertical;font:13px/1.8 ui-monospace,Consolas,monospace}
input{font:13px ui-monospace,Consolas,monospace}
button{border:0;cursor:pointer;background:var(--accent);color:#fff;font-weight:600}
button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
details{position:relative;min-width:0}
summary,.menu button{display:flex;align-items:center;gap:.5rem;white-space:nowrap}
summary{cursor:pointer;list-style:none;overflow:hidden}
summary::-webkit-details-marker{display:none}
summary::after{content:"▾";margin-left:auto;color:var(--muted)}
details img{width:24px;height:16px;flex:none;object-fit:cover;border-radius:3px}
.menu{position:absolute;z-index:2;top:2.8rem;right:0;width:max(100%,14rem);max-height:15rem;overflow:auto;padding:.25rem;background:var(--card);border:1px solid var(--line);border-radius:.6rem;box-shadow:0 12px 28px -12px rgba(0,0,0,.25)}
.menu button{width:100%;padding:.45rem .6rem;background:none;color:var(--text);font-weight:400}
.menu button:hover{background:var(--bg)}
#add{height:2.5rem;background:none;color:var(--accent);border:1px dashed var(--accent);font-size:1.3rem;line-height:1}
#rules{display:grid;gap:.75rem}
#rules:empty{display:none}
.rule{grid-template-columns:minmax(0,1fr) 2rem;align-items:center}
.rule details{grid-column:1/-1;grid-row:2}
.rule textarea{min-height:5rem;grid-column:1;grid-row:1}
.remove{grid-column:2;grid-row:1;align-self:start;height:2rem;background:none;color:var(--muted);font-size:1.2rem}
.remove:hover{color:var(--bad)}
#save{padding:0 2rem;height:2.5rem}
progress{width:100%;height:4px;accent-color:var(--accent)}
#status{margin:0;flex:1;color:var(--muted)}
#status[data-tone=ok]{color:var(--ok)}
#status[data-tone=bad]{color:var(--bad)}
ol{margin:0;padding:0;list-style:none;max-height:12rem;overflow:auto;font:13px ui-monospace,Consolas,monospace}
li{display:flex;justify-content:space-between;padding:.4rem .25rem;border-top:1px solid var(--line)}
.fast{color:var(--ok)}.mid{color:var(--mid)}.slow{color:var(--bad)}
</style>
</head><body><div id="app">
<div class="card">
<details id="picker"><summary aria-label="Default country"><img id="flag" alt="" hidden><span id="label">No IP</span></summary><div id="menu" class="menu"></div></details>
<select id="country" hidden><option value="" hidden>Manual list</option><option value="none">No IP</option></select>
<div id="meter" hidden><progress id="bar" value="0" max="1" aria-label="Test progress"></progress></div>
<textarea id="proxies" dir="ltr" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="Default proxy IPs" placeholder="Default: 104.168.76.144:443"></textarea>
<ol id="results" aria-label="Test results" hidden></ol>
</div>
<div class="column">
<div id="rules"></div>
<button id="add" type="button" aria-label="Add routing rule">+</button>
</div>
<label class="card toggle wide">Block ads<input id="ads" type="checkbox" role="switch" disabled></label>
<footer class="wide"><p id="status" role="status" aria-live="polite"></p><button id="save" type="button">Save</button></footer>
</div>
<script>
const MAX = 10;
const NL = String.fromCharCode(10);
const $ = (id) => document.getElementById(id);
const names = new Intl.DisplayNames(['en'], { type: 'region' });
const codes = 'AE AF AR AT AU BE BG BH BR CA CH CL CN CO CZ DE DK EG ES FI FR GB GE GR HK HR HU ID IE IL IN IQ IR IS IT JP KE KR KW KZ LB MX MY NG NL NO NZ OM PE PH PK PL PT QA RO RS RU SA SE SG TH TR TW UA US VN ZA'.split(' ');
codes.sort((a, b) => names.of(a).localeCompare(names.of(b), 'en')).forEach((c) => $('country').add(new Option(names.of(c), c)));
const flagUrl = (cc) => 'https://flagcdn.com/w40/' + cc.toLowerCase() + '.png';
const buildMenu = (details, menu, options, onPick) => options.forEach((option) => {
  const button = document.createElement('button');
  button.type = 'button';
  if (option.value !== 'none') {
    const image = new Image(24, 16);
    image.alt = '';
    image.loading = 'lazy';
    image.src = flagUrl(option.value);
    button.append(image);
  }
  button.append(option.text);
  button.onclick = () => {
    details.open = false;
    onPick(option.value);
  };
  menu.append(button);
});
const countries = [...$('country').options].filter((o) => !o.hidden && o.value !== 'none');
buildMenu($('picker'), $('menu'), [...$('country').options].filter((o) => !o.hidden), (value) => {
  if ($('country').value === value) return;
  $('country').value = value;
  $('country').onchange();
});
const closeMenus = (keep) => document.querySelectorAll('details[open]').forEach((d) => { if (!d.contains(keep)) d.open = false; });
document.addEventListener('click', (e) => closeMenus(e.target));
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenus(null); });
const showLabel = () => { $('label').textContent = $('country').selectedOptions[0].text; };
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
  if (!res.ok) throw new Error((res.status + ' ' + await res.text()).trim());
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
    $('country').value = $('proxies').value.trim() ? '' : 'none';
    $('flag').hidden = true;
    $('flag').removeAttribute('src');
    showLabel();
    return;
  }
  if (!$('country').querySelector('option[value="' + cc + '"]')) $('country').add(new Option(names.of(cc), cc));
  $('country').value = cc;
  showLabel();
  $('flag').onerror = () => { $('flag').hidden = true; };
  $('flag').src = flagUrl(cc);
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
  const country = validCode($('country').value) ? $('country').value : '';
  $('save').disabled = true;
  try {
    const state = await api('/admin/proxies', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proxies: list, country }) });
    writeCache({ proxies: list, country: validCode(state?.country?.code) ? state.country.code : country }, true);
    showCountry(country);
    say('Saved', 'ok');
    return true;
  } catch {
    say("Couldn't save. Check the IP:Port list and KV binding.", 'bad');
    return false;
  } finally {
    $('save').disabled = false;
  }
};

const testList = async (cc, alive, onProgress) => {
  const list = await api('/admin/list?cc=' + cc);
  const found = [];
  let next = 0, done = 0;
  await Promise.all(Array.from({ length: 10 }, async () => {
    while (next < list.length && alive()) {
      const address = list[next++];
      const ping = await api('/admin/ping?address=' + address).catch(() => null);
      if (!alive()) return;
      if (ping !== null) found.push({ address, ping });
      found.sort((a, b) => a.ping - b.ping);
      onProgress(found, ++done, list.length);
    }
  }));
  return found;
};

let rulesLoaded = false;

const addRule = (saved = {}) => {
  const row = document.createElement('div');
  row.className = 'card rule';
  row.rule = { country: saved.country || '', proxies: saved.proxies || [] };
  const input = document.createElement('textarea');
  input.rows = 3;
  input.value = saved.pattern || '';
  input.placeholder = '*.ir, youtu.be' + NL + '1.1.1.1';
  input.dir = 'ltr';
  input.autocapitalize = 'off';
  input.spellcheck = false;
  input.setAttribute('aria-label', 'Domain, IP or IP range');
  const details = document.createElement('details');
  const summary = document.createElement('summary');
  const menu = document.createElement('div');
  menu.className = 'menu';
  details.append(summary, menu);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'remove';
  remove.textContent = '×';
  remove.setAttribute('aria-label', 'Remove rule');
  const show = (note) => {
    const cc = row.rule.country;
    summary.replaceChildren();
    if (cc) {
      const image = new Image(24, 16);
      image.alt = '';
      image.src = flagUrl(cc);
      summary.append(image);
    }
    summary.append(cc ? names.of(cc) + (note ? ' · ' + note : '') : 'Country');
  };
  remove.onclick = () => {
    row.remove();
    say('Press Save to apply');
  };
  buildMenu(details, menu, countries, async (cc) => {
    const id = (row.run || 0) + 1;
    row.run = id;
    row.rule = { country: cc, proxies: [] };
    const alive = () => row.isConnected && row.run === id;
    show('…');
    try {
      const found = await testList(cc, alive, (items, done, total) => show(done + '/' + total));
      if (!alive()) return;
      row.rule.proxies = found.slice(0, 3).map((r) => r.address);
      show(row.rule.proxies.length ? row.rule.proxies.length : '✕');
      if (row.rule.proxies.length) say('Press Save to apply');
    } catch {
      if (alive()) show('✕');
    }
  });
  show(row.rule.proxies.length ? row.rule.proxies.length : '');
  row.append(input, details, remove);
  $('rules').append(row);
};

const saveRules = async () => {
  const rules = [...$('rules').children].map((row) => ({ pattern: row.querySelector('textarea').value.trim(), country: row.rule.country, proxies: row.rule.proxies }));
  if (rules.some((r) => !r.pattern || !r.proxies.length)) return say('Each rule needs a target and a tested country', 'bad');
  try {
    await api('/admin/rules', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rules }) });
    say('Saved', 'ok');
  } catch (error) {
    say("Couldn't save rules: " + error.message, 'bad');
  }
};

const render = () => {
  results.sort((a, b) => a.ping - b.ping);
  $('results').hidden = !results.length;
  $('results').replaceChildren(...results.map((r) => {
    const item = document.createElement('li');
    const ping = document.createElement('span');
    ping.className = r.ping < 100 ? 'fast' : r.ping < 250 ? 'mid' : 'slow';
    ping.textContent = r.ping + ' ms';
    item.append(r.address, ping);
    return item;
  }));
};

$('save').onclick = async () => {
  if (await save() && rulesLoaded) await saveRules();
};

$('ads').onchange = async () => {
  const toggle = $('ads');
  toggle.disabled = true;
  try {
    await api('/admin/ads', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ enabled: toggle.checked }) });
    say('Saved', 'ok');
  } catch {
    toggle.checked = !toggle.checked;
    say("Couldn't save ad blocking", 'bad');
  } finally {
    toggle.disabled = false;
  }
};

$('add').onclick = () => {
  if (!rulesLoaded) return say('Rules are not loaded. Reload the page.', 'bad');
  if ($('rules').children.length >= 20) return;
  addRule();
  $('rules').lastElementChild.querySelector('textarea').focus();
};

$('country').onchange = async () => {
  const id = ++run;
  const cc = $('country').value;
  results = [];
  render();
  if (cc === 'none') {
    $('proxies').value = '';
    showCountry('');
    meter(false);
    await save();
    return;
  }
  showCountry(cc);
  saveCountry(cc);
  meter(true, 0);
  say('Loading…');
  try {
    await testList(cc, () => id === run, (items, done, total) => {
      results = items;
      render();
      $('bar').value = done / total;
      say(done + ' / ' + total + ' tested · ' + items.length + ' working');
    });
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
  $('ads').checked = server.ads === true;
  $('ads').disabled = server.kv === false;
  if (Array.isArray(server.rules)) {
    rulesLoaded = true;
    server.rules.forEach(addRule);
  }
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

const savedProxies = async (env, fallback = PROXY_IPS) => (await env.KV?.get(KV_KEY, { type: 'json' }).catch(() => null)) ?? fallback;
const savedCountry = async (env) => countryInfo(await env.KV?.get(KV_COUNTRY_KEY).catch(() => null));
const savedRules = async (env) => {
  try {
    return (await env.KV?.get(KV_RULES_KEY, { type: 'json' })) ?? [];
  } catch {
    return null;
  }
};
const savedAds = async (env) => (await env.KV?.get(KV_ADS_KEY, { type: 'json' }).catch(() => null)) === true;
const validProxies = (list) => Array.isArray(list) && list.length <= MAX_PROXIES && list.every((a) => typeof a === 'string' && ADDRESS.test(a));
const validRule = (rule) => parsePatterns(rule?.pattern) && typeof rule.country === 'string' && validCountry(rule.country) && validProxies(rule.proxies) && rule.proxies.length > 0;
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
    if (!validProxies(list)) return status(400);
    if (code !== undefined && code !== '' && !(typeof code === 'string' && validCountry(code))) return status(400);
    if (list.length) await env.KV.put(KV_KEY, JSON.stringify(list));
    else await env.KV.delete(KV_KEY);
    proxyStore.set(list.length ? list : null);
    if (code !== undefined) await putCountry(env, code);
    return json({ proxies: list, country: code === undefined ? await savedCountry(env) : countryInfo(code) });
  }
  if (pathname === '/admin/rules') {
    if (method !== 'POST' || !isJson(request)) return status(405);
    if (!env.KV) return status(503);
    const rules = (await request.json().catch(() => null))?.rules;
    if (!Array.isArray(rules) || rules.length > MAX_RULES) return status(400);
    const invalid = rules.find((rule) => !validRule(rule));
    if (invalid !== undefined) {
      const item = typeof invalid?.pattern === 'string' && splitPatterns(invalid.pattern).find((part) => !parsePattern(part));
      return new Response(item ? `invalid: ${item}` : 'invalid country or IP list', { status: 400 });
    }
    const list = rules.map(({ pattern, country, proxies }) => ({ pattern: pattern.trim().toLowerCase(), country, proxies }));
    if (list.length) await env.KV.put(KV_RULES_KEY, JSON.stringify(list));
    else await env.KV.delete(KV_RULES_KEY);
    ruleStore.set(list);
    return json(list);
  }
  if (pathname === '/admin/ads') {
    if (method !== 'POST' || !isJson(request)) return status(405);
    if (!env.KV) return status(503);
    const enabled = (await request.json().catch(() => null))?.enabled;
    if (typeof enabled !== 'boolean') return status(400);
    if (enabled) await env.KV.put(KV_ADS_KEY, 'true');
    else await env.KV.delete(KV_ADS_KEY);
    adStore.set(enabled);
    return json({ enabled });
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
    const [proxies, country, rules, ads] = await Promise.all([savedProxies(env, []), savedCountry(env), savedRules(env), savedAds(env)]);
    return json({ proxies, country, rules, ads, kv: !!env.KV });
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
