import { connect } from 'cloudflare:sockets';

const UUID = '00000000-0000-4000-8000-000000000000';
const SERVICE_NAME = 'grpc';
const PROXY_IPS = ['104.168.76.144:443'];
const NAT64_PREFIXES = ['2a00:1098:2b::', '2a00:1098:2c:1::', '2a01:4f8:c2c:123f:64::', '2a01:4f9:c010:3f02:64::'];
const PROXY_LIST_URL = 'https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/';
const KV_PROXIES = 'proxy_ips';
const KV_COUNTRY = 'proxy_country';
const KV_RULES = 'proxy_rules';
const KV_ADS = 'block_ads';
const ADS = new Set('doubleclick.net googlesyndication.com googleadservices.com adservice.google.com 2mdn.net adnxs.com appnexus.com adsrvr.org adform.net amazon-adsystem.com criteo.com criteo.net taboola.com outbrain.com pubmatic.com rubiconproject.com openx.net smartadserver.com advertising.com media.net bidswitch.net casalemedia.com'.split(' '));

const USER_ID = Uint8Array.from(UUID.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
const PATHS = new Set([`/${SERVICE_NAME}/Tun`, `/${SERVICE_NAME}/TunMulti`]);
const CONFIG_PATH = `/${UUID}`;
const ADMIN_PATH = '/admin';
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const parseAddress = (value) => {
  if (typeof value !== 'string') return null;
  const match = /^([^:\s]+):(\d{1,5})$/.exec(value);
  if (!match) return null;
  const host = match[1];
  const port = Number(match[2]);
  if (port < 1 || port > 65535) return null;
  return IPV4.test(host) || HOSTNAME.test(host) ? { host, port } : null;
};
const COUNTRY = /^[A-Z]{2}$/;
const NO_STORE = { 'cache-control': 'no-store' };

const decoder = new TextDecoder();
const goodRoutes = new Map();
const dnsCache = new Map();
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
  const text = `grpc-status:${code}\r\n`;
  const out = new Uint8Array(5 + text.length);
  out[0] = 128;
  out[4] = text.length;
  for (let i = 0; i < text.length; i++) out[5 + i] = text.charCodeAt(i);
  return out;
};

const parseHeader = (d) => {
  if (d.length < 22 || d[0] !== 0) return null;
  for (let i = 0; i < 16; i++) if (d[i + 1] !== USER_ID[i]) return null;
  let p = 18 + d[17];
  if (p + 4 > d.length || d[p] !== 1) return null;
  const port = (d[p + 1] << 8) | d[p + 2];
  const type = d[p + 3];
  p += 4;
  const length = type === 1 ? 4 : type === 2 ? d[p++] : type === 3 ? 16 : 0;
  if (!length || p + length > d.length) return null;
  const bytes = d.subarray(p, p + length);
  let host;
  if (type === 1) host = bytes.join('.');
  else if (type === 2) host = decoder.decode(bytes);
  else host = `[${Array.from({ length: 8 }, (_, i) => ((bytes[i * 2] << 8) | bytes[i * 2 + 1]).toString(16)).join(':')}]`;
  return { host, port, offset: p + length };
};

const open = async (hostname, port, timeout = 3000) => {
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
  if (IPV4.test(host)) return host;
  if (host.startsWith('[')) throw new Error('ipv6 target');
  const hit = dnsCache.get(host);
  if (hit && Date.now() < hit.expires) return hit.ip;
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(3000),
    cf: { cacheEverything: true, cacheTtl: 300 },
  });
  if (!res.ok) throw new Error('dns failed');
  const ip = (await res.json()).Answer?.find((a) => a.type === 1)?.data;
  if (!ip) throw new Error('no A record');
  remember(dnsCache, host, { ip, expires: Date.now() + 300000 }, 500);
  return ip;
};

const dialRoute = async (route, host, port) => {
  if (!route) return open(host, port);
  if (route.endsWith('::')) {
    const [a, b, c, d] = (await resolveIPv4(host)).split('.');
    return open(`[${route}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}]`, port);
  }
  const target = parseAddress(route);
  if (!target) throw new Error('invalid route');
  return open(target.host, target.port);
};

const toNumber = (ip) => ip.split('.').reduce((total, part) => total * 256 + Number(part), 0);

const parsePattern = (pattern) => {
  if (pattern.length > 253) return null;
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
  .split(/[\s,;]+/)
  .map((item) => item.replace(/\.$/, ''))
  .filter(Boolean);

const normalize = (host) => host.toLowerCase().replace(/\.$/, '');

const matchRule = (name, rules) => {
  const number = IPV4.test(name) ? toNumber(name) : null;
  return rules.find(({ domain, low, high }) => (domain
    ? name === domain || name.endsWith(`.${domain}`)
    : number !== null && number >= low && number <= high));
};

const isAd = (name) => {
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
  const keep = (raw, until) => {
    value = parse(raw ?? fallback);
    expires = until;
  };
  const set = (origin, raw) => {
    const until = Date.now() + 600000;
    keep(raw, until);
    return caches.default.put(`${origin}/__config/${key}`, Response.json({ raw, until }, { headers: { 'cache-control': 'max-age=600' } })).catch(noop);
  };
  const load = async (env, origin) => {
    if (Date.now() < expires) return value;
    try {
      const hit = await caches.default.match(`${origin}/__config/${key}`).then((res) => res?.json()).catch(noop);
      if (hit && Date.now() < hit.until) keep(hit.raw, hit.until);
      else await set(origin, (await env.KV?.get(key, 'json')) ?? null);
    } catch {
      value ??= parse(fallback);
      expires = Date.now() + 30000;
    }
    return value;
  };
  return { load, set };
};

const proxyStore = kvCache(KV_PROXIES, PROXY_IPS);
const adStore = kvCache(KV_ADS, false);
const ruleStore = kvCache(KV_RULES, [], (list) => list.flatMap(({ pattern, proxies }) => splitPatterns(pattern).map(parsePattern).filter(Boolean).map((matcher) => ({ ...matcher, proxies }))));

const tunnel = async (request, writable, isWeb, env, origin) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  let socket, writer, downlink;
  let routes = [''];
  let expanded = false;
  let closed = false;
  let ended = false;
  let first = 0;
  let tries = 0;
  let route = '';
  let cacheKey;
  let replay = [];
  let replaySize = 0;
  let queue = Promise.resolve();

  const expand = async () => {
    routes = ['', ...(await proxyStore.load(env, origin)), ...NAT64_PREFIXES];
    expanded = true;
  };

  const exhausted = () => expanded && tries >= routes.length;

  const dial = async (host, port) => {
    while (!closed && !exhausted()) {
      if (tries >= routes.length) {
        await expand();
        continue;
      }
      route = routes[(first + tries++) % routes.length];
      try {
        const next = await dialRoute(route, host, port);
        if (closed) next.close().catch(noop);
        else {
          socket = next;
          writer = next.writable.getWriter();
          return;
        }
      } catch {}
    }
    if (!closed) throw new Error('no route');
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
      if (replaySize > 65536) replay = null;
    }
    return write(chunk);
  };

  const pipeDown = async (host, port) => {
    let pad = 2;
    let received = false;
    for (;;) {
      try {
        const source = socket.readable.getReader({ mode: 'byob' });
        let view = new Uint8Array(65536);
        for (;;) {
          const { done, value } = await source.read(view);
          if (done) break;
          if (!received) {
            received = true;
            replay = null;
            if (route) remember(goodRoutes, cacheKey, route, 1000);
            else goodRoutes.delete(cacheKey);
          }
          await out.write(encodeFrame(value, pad));
          pad = 0;
          view = new Uint8Array(value.buffer);
        }
      } catch {}
      if (received || closed || !replay || exhausted()) break;
      socket.close().catch(noop);
      let retried = false;
      await enqueue(async () => {
        if (closed || !replay) return;
        await dial(host, port);
        if (closed) return;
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
    if (!header) throw new Error('bad request');
    const { host, port, offset } = header;
    const name = normalize(host);
    if (isAd(name) && await adStore.load(env, origin)) return shutdown();
    const rule = matchRule(name, await ruleStore.load(env, origin));
    cacheKey = `${rule ? 'rule' : 'default'}|${name}:${port}`;
    const known = goodRoutes.get(cacheKey);
    if (rule) {
      routes = [...rule.proxies, '', ...NAT64_PREFIXES];
      expanded = true;
    } else if (known) await expand();
    first = Math.max(0, routes.indexOf(known));
    await dial(host, port);
    if (closed) return;
    if (offset < data.length) await send(data.subarray(offset));
    downlink = pipeDown(host, port).catch(fail);
  };

  const forward = (data) => {
    if (!replay) return write(data);
    return enqueue(() => {
      if (!closed) return writer ? send(data) : start(data);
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
        if (length > 1048576) throw new Error('frame too large');
        const stop = off + 5 + length;
        if (stop > size) {
          need = 5 + length;
          break;
        }
        for (let i = off + 5; i < stop;) {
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
    await (downlink ?? shutdown());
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
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Config</title>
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
</head><body><main><h1>VLESS gRPC Config</h1>
<textarea id="link" rows="7" readonly aria-label="Config">${link}</textarea>
<div class="row"><button id="copy" type="button">Copy config</button><span id="status" role="status" aria-live="polite"></span></div>
<script>
document.getElementById('copy').onclick = async () => {
  const link = document.getElementById('link');
  const status = document.getElementById('status');
  try {
    await navigator.clipboard.writeText(link.value);
    status.textContent = 'Copied';
  } catch {
    link.select();
    status.textContent = 'Copy the text manually';
  }
};
</script></main></body></html>`;
};

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Proxy Admin</title>
<style>
:root{color-scheme:light;--bg:#f4f5f7;--card:#fff;--text:#111827;--muted:#6b7280;--line:#e5e7eb;--accent:#2563eb;--bad:#dc2626;--ok:#15803d}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;padding:2rem 1rem;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
#app{max-width:26rem;margin:0 auto;display:grid;gap:.75rem}
.card{display:grid;gap:.5rem;padding:.75rem;background:var(--card);border:1px solid var(--line);border-radius:1rem}
input,textarea,summary,button{font:inherit;color:inherit;border-radius:.6rem}
input,textarea,summary{width:100%;min-width:0;padding:.55rem .7rem;background:var(--card);border:1px solid var(--line)}
textarea{resize:vertical;font:13px/1.7 ui-monospace,Consolas,monospace}
button{border:0;background:none;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.head{display:flex;gap:.5rem;align-items:center}
details{position:relative;flex:1;min-width:0}
summary,.options button{display:flex;align-items:center;gap:.6rem}
summary{cursor:pointer;list-style:none}
summary::-webkit-details-marker{display:none}
summary::after{content:"▾";margin-left:auto;color:var(--muted)}
.icon{width:24px;flex:none;text-align:center}
img.icon{height:16px;object-fit:cover;border-radius:3px}
.menu{position:absolute;z-index:2;inset:calc(100% + .3rem) 0 auto;padding:.35rem;background:var(--card);border:1px solid var(--line);border-radius:.75rem;box-shadow:0 14px 30px -12px rgba(0,0,0,.25)}
.options{max-height:15rem;overflow:auto;margin-top:.25rem}
.options button{width:100%;padding:.45rem .6rem;text-align:left}
.options button:hover{background:var(--bg)}
.remove{width:2rem;font-size:1.2rem;color:var(--muted)}
.remove:hover{color:var(--bad)}
#rules{display:grid;gap:.75rem}
#rules:empty{display:none}
#add{padding:.55rem;color:var(--accent);border:1px dashed var(--accent)}
.toggle{display:flex;justify-content:space-between;align-items:center;cursor:pointer}
.toggle input{appearance:none;width:2.6rem;height:1.5rem;padding:0;border:0;border-radius:1rem;background:#cbd5e1;cursor:pointer}
.toggle input::before{content:"";display:block;width:1.2rem;height:1.2rem;margin:.15rem;border-radius:50%;background:#fff;transition:transform .15s}
.toggle input:checked{background:var(--accent)}
.toggle input:checked::before{transform:translateX(1.1rem)}
#save{padding:.7rem;background:var(--accent);color:#fff;font-weight:600}
#status{margin:0;min-height:1.5em;text-align:center;color:var(--muted)}
#status[data-tone=ok]{color:var(--ok)}
#status[data-tone=bad]{color:var(--bad)}
</style>
</head><body><div id="app">
<div class="card" id="default"><strong>🌐 All traffic</strong></div>
<div id="rules"></div>
<button id="add" type="button">+ Add rule</button>
<label class="card toggle">🛡️ Block ads<input id="ads" type="checkbox" role="switch" disabled></label>
<button id="save" type="button" disabled>Save</button>
<p id="status" role="status" aria-live="polite"></p>
</div>
<script>
const $ = (id) => document.getElementById(id);
const create = (tag, props) => Object.assign(document.createElement(tag), props);
const english = new Intl.DisplayNames(['en'], { type: 'region' });
const countries = 'AE AF AR AT AU BE BG BH BR CA CH CL CN CO CZ DE DK EG ES FI FR GB GE GR HK HR HU ID IE IL IN IQ IR IS IT JP KE KR KW KZ LB MX MY NG NL NO NZ OM PE PH PK PL PT QA RO RS RU SA SE SG TH TR TW UA US VN ZA'.split(' ')
  .map((code) => ({ value: code, name: english.of(code), search: (code + ' ' + english.of(code)).toLowerCase() }))
  .sort((a, b) => a.name.localeCompare(b.name, 'en'));
const NONE = { value: 'none', name: 'No IP', icon: '🚫', search: 'no ip' };
const CUSTOM = { value: 'custom', name: 'Custom', icon: '✏️', search: 'custom' };
const PRESETS = [
  ['us', 'USA, Google LLC, Tencent, Stark, Amazon Tech', 'nima.nscl.ir'],
  ['tr', 'Turkey, Istanbul, Stark Industries, PQ Hosting', 'turk.radicalization.ir'],
  ['ir', 'Across Iran, BPB LTD', 'bpb.yousef.isegaro.com'],
  ['', 'Worldwide IPs 2', 'proxyip.cmliussss.net'],
].map(([flag, name, host]) => ({
  value: host,
  name,
  flag,
  icon: flag ? '' : '🌎',
  proxy: host + ':443',
  search: (flag + ' ' + name + ' ' + host).toLowerCase(),
}));
const ROUTE_CHOICES = [NONE, CUSTOM, ...PRESETS];
const presetOf = (list) => PRESETS.find((preset) => list.length === 1 && list[0].toLowerCase() === preset.proxy);
const CACHE_KEY = 'admin_saved';

const say = (text = '', tone = '') => {
  $('status').textContent = text;
  $('status').dataset.tone = tone;
};

const api = async (path, body) => {
  const res = await fetch(location.pathname + path, body && { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error((res.status + ' ' + await res.text()).trim());
  return res.json();
};

const iconOf = (choice) => {
  if (choice.icon) return create('span', { className: 'icon', textContent: choice.icon });
  return create('img', { className: 'icon', alt: '', loading: 'lazy', src: 'https://flagcdn.com/w40/' + (choice.flag || choice.value).toLowerCase() + '.png' });
};

const testCountry = async (code, alive, progress) => {
  const list = await api('/list?cc=' + code);
  const found = [];
  let next = 0, done = 0;
  await Promise.all(Array.from({ length: 10 }, async () => {
    while (next < list.length && alive()) {
      const address = list[next++];
      const ping = await api('/ping?address=' + address).catch(() => null);
      if (ping !== null) found.push({ address, ping });
      if (alive()) progress(++done + '/' + list.length);
    }
  }));
  return found.sort((a, b) => a.ping - b.ping).slice(0, 10).map((r) => r.address);
};

const createRoute = (card, choices, saved) => {
  const savedPreset = presetOf(saved.proxies);
  let value = saved.country || (saved.proxies.length ? (savedPreset ? savedPreset.value : 'custom') : choices.includes(NONE) ? 'none' : '');
  let proxies = saved.proxies;
  let run = 0;
  const head = create('div', { className: 'head' });
  const details = create('details');
  const summary = create('summary');
  const menu = create('div', { className: 'menu' });
  const search = create('input', { type: 'search', placeholder: 'Search…', ariaLabel: 'Search country or preset' });
  const options = create('div', { className: 'options' });
  const custom = create('textarea', { rows: 2, dir: 'ltr', spellcheck: false, placeholder: 'IP or domain, optional :Port', ariaLabel: 'Proxy IPs or domains in priority order', value: value === 'custom' ? proxies.join(String.fromCharCode(10)) : '' });

  const show = (note) => {
    const choice = choices.concat(countries).find((c) => c.value === value);
    summary.replaceChildren();
    if (choice) summary.append(iconOf(choice), choice.name + (note ? ' · ' + note : ''));
    else summary.append(value || 'Select country');
    custom.hidden = value !== 'custom';
  };

  const pick = async (next) => {
    details.open = false;
    value = next;
    proxies = [];
    const id = ++run;
    say();
    show();
    if (value === 'custom') return custom.focus();
    if (value === 'none') return;
    const alive = () => id === run && card.isConnected;
    const preset = PRESETS.find((item) => item.value === value);
    if (preset) {
      proxies = [preset.proxy];
      show();
      api('/ping?address=' + encodeURIComponent(preset.proxy)).then((result) => {
        if (alive()) show(result === null ? 'unreachable' : '✓');
      }).catch(() => { if (alive()) show('failed'); });
      return;
    }
    show('…');
    try {
      const found = await testCountry(next, alive, show);
      if (!alive()) return;
      proxies = found;
      show(found.length ? '✓' : 'no working IP');
    } catch {
      if (alive()) show('failed');
    }
  };

  const buttons = choices.concat(countries).map((choice) => {
    const button = create('button', { type: 'button', onclick: () => pick(choice.value) });
    button.append(iconOf(choice), choice.name);
    return { button, search: choice.search };
  });
  options.append(...buttons.map((b) => b.button));

  search.oninput = () => {
    const query = search.value.trim().toLowerCase();
    buttons.forEach((b) => { b.button.hidden = !b.search.includes(query); });
  };
  search.onkeydown = (event) => {
    if (event.key !== 'Enter') return;
    buttons.find((b) => !b.button.hidden)?.button.click();
  };
  details.ontoggle = () => {
    if (!details.open) return;
    search.value = '';
    search.oninput();
    search.focus();
  };

  menu.append(search, options);
  details.append(summary, menu);
  head.append(details);
  card.append(head, custom);
  show();

  return () => {
    if (value === 'none') return { country: '', proxies: [] };
    if (value === 'custom') {
      const list = custom.value.split(/[\\s,;]+/).filter(Boolean).map((ip) => (ip.includes(':') ? ip : ip + ':443'));
      return list.length && list.length <= 10 ? { country: '', proxies: list } : null;
    }
    if (PRESETS.some((item) => item.value === value)) return { country: '', proxies };
    return proxies.length ? { country: value, proxies } : null;
  };
};

let readDefault;

const addRule = (saved = { pattern: '', country: '', proxies: [] }) => {
  const card = create('div', { className: 'card' });
  const pattern = create('textarea', { rows: 2, dir: 'ltr', spellcheck: false, placeholder: '*.ir, youtube.com, 1.1.1.1', ariaLabel: 'Domains or IPs', value: saved.pattern });
  card.append(pattern);
  const read = createRoute(card, ROUTE_CHOICES, saved);
  card.querySelector('.head').append(create('button', { type: 'button', className: 'remove', textContent: '×', ariaLabel: 'Remove rule', onclick: () => { card.remove(); say(); } }));
  card.read = () => {
    const route = read();
    return route && pattern.value.trim() ? { pattern: pattern.value.trim(), ...route } : null;
  };
  $('rules').append(card);
  return pattern;
};

const render = (state) => {
  readDefault = createRoute($('default'), ROUTE_CHOICES, { country: state.country, proxies: state.proxies });
  state.rules.forEach(addRule);
};

$('add').onclick = () => {
  if (readDefault && $('rules').children.length < 20) addRule().focus();
};

$('save').onclick = async () => {
  const route = readDefault();
  const rules = [...$('rules').children].map((card) => card.read());
  if (!route || rules.includes(null)) return say('Complete each selection first', 'bad');
  $('save').disabled = true;
  say('Saving…');
  try {
    await api('/proxies', route);
    await api('/rules', { rules });
    try { localStorage.setItem(CACHE_KEY, JSON.stringify({ ...route, rules, at: Date.now() })); } catch {}
    say('Saved', 'ok');
  } catch (error) {
    say("Couldn't save: " + error.message, 'bad');
  } finally {
    $('save').disabled = false;
  }
};

$('ads').onchange = async () => {
  $('ads').disabled = true;
  try {
    await api('/ads', { enabled: $('ads').checked });
    say('Saved', 'ok');
  } catch {
    $('ads').checked = !$('ads').checked;
    say("Couldn't save ad blocking", 'bad');
  } finally {
    $('ads').disabled = false;
  }
};

const closeMenus = (keep) => document.querySelectorAll('details[open]').forEach((d) => { if (!d.contains(keep)) d.open = false; });
document.addEventListener('click', (event) => closeMenus(event.target));
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeMenus(null); });

api('/state').then((server) => {
  if (!Array.isArray(server.rules)) throw new Error('rules');
  let recent = null;
  try {
    const cached = JSON.parse(localStorage.getItem(CACHE_KEY));
    if (cached && Date.now() - cached.at < 120000) recent = cached;
  } catch {}
  render(recent || server);
  $('ads').checked = server.ads;
  $('ads').disabled = $('save').disabled = !server.kv;
  if (!server.kv) say('KV binding is missing', 'bad');
}).catch(() => say("Couldn't load settings. Reload the page.", 'bad'));
</script></body></html>`;

const json = (data) => Response.json(data, { headers: NO_STORE });
const status = (code) => new Response(null, { status: code });
const html = (body, cache = 'no-store') => new Response(body, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': cache } });

const validProxies = (list) => Array.isArray(list) && list.length <= 10 && list.every((a) => parseAddress(a));

const save = async (env, key, value) => {
  if ((await env.KV.get(key)) === value) return;
  await (value === null ? env.KV.delete(key) : env.KV.put(key, value));
};

const saveProxies = async (env, origin, { proxies, country }) => {
  if (!validProxies(proxies) || (country !== '' && !COUNTRY.test(country))) return status(400);
  await Promise.all([
    save(env, KV_PROXIES, proxies.length ? JSON.stringify(proxies) : null),
    save(env, KV_COUNTRY, country || null),
  ]);
  await proxyStore.set(origin, proxies.length ? proxies : null);
  return json(true);
};

const saveRules = async (env, origin, { rules }) => {
  if (!Array.isArray(rules) || rules.length > 20) return status(400);
  const list = [];
  for (const rule of rules) {
    const { pattern, country, proxies } = rule ?? {};
    const items = typeof pattern === 'string' && pattern.length <= 2000 ? splitPatterns(pattern) : [];
    const bad = items.find((item) => !parsePattern(item));
    if (bad) return new Response(`invalid: ${bad}`, { status: 400 });
    if (!items.length || (country !== '' && !COUNTRY.test(country)) || !validProxies(proxies) || (country !== '' && !proxies.length)) {
      return new Response('invalid country, IP or domain list', { status: 400 });
    }
    list.push({ pattern: pattern.trim().toLowerCase(), country, proxies });
  }
  await save(env, KV_RULES, list.length ? JSON.stringify(list) : null);
  await ruleStore.set(origin, list);
  return json(true);
};

const saveAds = async (env, origin, { enabled }) => {
  if (typeof enabled !== 'boolean') return status(400);
  await save(env, KV_ADS, enabled ? 'true' : null);
  await adStore.set(origin, enabled);
  return json(true);
};

const readState = async (env) => {
  const values = await env.KV?.get([KV_PROXIES, KV_COUNTRY, KV_RULES, KV_ADS]);
  const read = (key, fallback) => JSON.parse(values?.get(key) ?? fallback);
  return json({
    proxies: read(KV_PROXIES, '[]'),
    country: values?.get(KV_COUNTRY) ?? '',
    rules: read(KV_RULES, '[]'),
    ads: read(KV_ADS, 'false') === true,
    kv: !!env.KV,
  });
};

const listProxies = async (code) => {
  if (!COUNTRY.test(code)) return status(400);
  const res = await fetch(`${PROXY_LIST_URL}${code}.txt`, { cf: { cacheEverything: true, cacheTtl: 300 } });
  if (!res.ok) return status(res.status);
  const list = new Set();
  for (const line of (await res.text()).split('\n')) {
    const [ip, port = '443'] = line.trim().split(/[:\s]+/);
    const address = `${ip}:${port}`;
    if (parseAddress(address)) list.add(address);
  }
  return json([...list]);
};

const ping = async (address) => {
  const match = parseAddress(address);
  if (!match) return status(400);
  const started = Date.now();
  try {
    const socket = await open(match.host, match.port, 2000);
    const elapsed = Date.now() - started;
    socket.close().catch(noop);
    return json(elapsed);
  } catch {
    return json(null);
  }
};

const SAVERS = { '/proxies': saveProxies, '/rules': saveRules, '/ads': saveAds };

const admin = async (request, { pathname, searchParams, origin }, env) => {
  const action = pathname.slice(ADMIN_PATH.length);
  if (request.method === 'GET') {
    if (!action) return html(ADMIN_HTML);
    if (action === '/state') return readState(env);
    if (action === '/list') return listProxies(searchParams.get('cc')?.toUpperCase() ?? '');
    if (action === '/ping') return ping(searchParams.get('address'));
    return status(404);
  }
  const saver = SAVERS[action];
  if (request.method !== 'POST' || !saver || !request.headers.get('content-type')?.startsWith('application/json')) return status(405);
  if (!env.KV) return status(503);
  const body = await request.json().catch(noop);
  return body ? saver(env, origin, body) : status(400);
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;
    if (request.method === 'POST' && PATHS.has(pathname)) {
      const type = request.headers.get('content-type');
      if (!request.body || !type?.startsWith('application/grpc')) return status(404);
      const { readable, writable } = new IdentityTransformStream();
      ctx.waitUntil(tunnel(request, writable, type.startsWith('application/grpc-web'), env, url.origin));
      return new Response(readable, { headers: { 'content-type': type, ...NO_STORE } });
    }
    if (pathname === ADMIN_PATH || pathname.startsWith(`${ADMIN_PATH}/`)) {
      try {
        return await admin(request, url, env);
      } catch {
        return status(500);
      }
    }
    if (request.method === 'GET') {
      if (pathname === '/') return html(NGINX_HTML, 'public, max-age=86400');
      if (pathname === CONFIG_PATH) return html(confPage(url.hostname));
    }
    return status(404);
  },
};
