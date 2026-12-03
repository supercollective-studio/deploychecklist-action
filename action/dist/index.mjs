// src/scan/types.ts
var TOOL_IDS = [
  "redirects",
  "robots",
  "sitemap",
  "open-graph",
  "twitter-card",
  "favicon",
  "security-headers",
  "meta-tags",
  "noindex",
  "canonical",
  "domain-expiry"
];

class ScanError extends Error {
  code;
  constructor(code, message) {
    super(message);
    this.name = "ScanError";
    this.code = code;
  }
}
function isToolId(value) {
  return TOOL_IDS.includes(value);
}

// src/scan/context.ts
var USER_AGENT = "DeployChecklistBot/1.0 (+https://deploychecklist.dev/bot/)";
var LIMITS = {
  fetchTimeoutMs: 8000,
  requestBudgetMs: 20000,
  htmlBytes: 2 * 1024 * 1024,
  sitemapBytes: 5 * 1024 * 1024,
  robotsBytes: 512 * 1024,
  imageProbeBytes: 128 * 1024,
  jsonBytes: 1024 * 1024,
  maxRedirects: 10,
  maxSubrequests: 45
};
function createContext(options = {}) {
  const now = options.now ?? Date.now;
  return {
    fetch: options.fetch ?? ((input, init) => fetch(input, init)),
    deadline: now() + (options.budgetMs ?? LIMITS.requestBudgetMs),
    now,
    ownHosts: options.ownHosts ?? [],
    extraHeaders: options.extraHeaders,
    extraHeadersOrigin: options.extraHeadersOrigin,
    allowLocal: options.allowLocal === true,
    dnsCache: new Map,
    memo: new Map,
    subrequests: 0
  };
}
function memoize(ctx, key, run) {
  const existing = ctx.memo.get(key);
  if (existing)
    return existing;
  const promise = run();
  ctx.memo.set(key, promise);
  return promise;
}
function takeSubrequest(ctx) {
  if (ctx.subrequests >= LIMITS.maxSubrequests) {
    throw new ScanError("fetch_failed", "This check needed more outgoing requests than one scan is allowed to make.");
  }
  ctx.subrequests++;
}

// src/scan/ip.ts
function parseIPv4(input) {
  const parts = input.split(".");
  if (parts.length !== 4)
    return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part))
      return null;
    const value = Number(part);
    if (value > 255)
      return null;
    octets.push(value);
  }
  return octets;
}
function parseIPv6(input) {
  let text = input.trim();
  if (text.startsWith("[") && text.endsWith("]"))
    text = text.slice(1, -1);
  const zone = text.indexOf("%");
  if (zone !== -1)
    text = text.slice(0, zone);
  if (!text.includes(":"))
    return null;
  let tail = [];
  const lastColon = text.lastIndexOf(":");
  const maybeV4 = text.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const v4 = parseIPv4(maybeV4);
    if (!v4)
      return null;
    tail = [v4[0] << 8 | v4[1], v4[2] << 8 | v4[3]];
    const prefix = text.slice(0, lastColon + 1);
    text = prefix.endsWith("::") ? prefix : prefix.slice(0, -1);
  }
  const doubleColon = text.indexOf("::");
  if (doubleColon !== text.lastIndexOf("::"))
    return null;
  const parseGroups = (chunk) => {
    if (chunk === "")
      return [];
    const groups = [];
    for (const group of chunk.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group))
        return null;
      groups.push(parseInt(group, 16));
    }
    return groups;
  };
  let words;
  const wanted = 8 - tail.length;
  if (doubleColon === -1) {
    const groups = parseGroups(text);
    if (!groups || groups.length !== wanted)
      return null;
    words = groups;
  } else {
    const head = parseGroups(text.slice(0, doubleColon));
    const rest = parseGroups(text.slice(doubleColon + 2));
    if (!head || !rest)
      return null;
    const missing = wanted - head.length - rest.length;
    if (missing < 1)
      return null;
    words = [...head, ...new Array(missing).fill(0), ...rest];
  }
  return [...words, ...tail];
}
var BLOCKED_V4 = [
  [[0, 0, 0, 0], 8],
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10],
  [[127, 0, 0, 0], 8],
  [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24],
  [[192, 0, 2, 0], 24],
  [[192, 31, 196, 0], 24],
  [[192, 52, 193, 0], 24],
  [[192, 88, 99, 0], 24],
  [[192, 168, 0, 0], 16],
  [[192, 175, 48, 0], 24],
  [[198, 18, 0, 0], 15],
  [[198, 51, 100, 0], 24],
  [[203, 0, 113, 0], 24],
  [[224, 0, 0, 0], 4],
  [[240, 0, 0, 0], 4]
];
function v4ToInt(octets) {
  return (octets[0] << 24 >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
}
function inV4Range(octets, [base, bits]) {
  const mask = bits === 0 ? 0 : 4294967295 << 32 - bits >>> 0;
  return (v4ToInt(octets) & mask) >>> 0 === (v4ToInt(base) & mask) >>> 0;
}
function isNonPublicIPv4(octets) {
  return BLOCKED_V4.some((range) => inV4Range(octets, range));
}
function wordsStartWith(words, prefix, bits) {
  let remaining = bits;
  for (let i = 0;remaining > 0; i++) {
    const take = Math.min(16, remaining);
    const mask = 65535 << 16 - take & 65535;
    if ((words[i] & mask) !== ((prefix[i] ?? 0) & mask))
      return false;
    remaining -= take;
  }
  return true;
}
function embeddedV4(words, highWord) {
  return [words[highWord] >> 8, words[highWord] & 255, words[highWord + 1] >> 8, words[highWord + 1] & 255];
}
function isNonPublicIPv6(words) {
  if (wordsStartWith(words, [0, 0, 0, 0, 0, 65535], 96))
    return true;
  if (wordsStartWith(words, [0, 0, 0, 0, 0, 0], 96))
    return true;
  if (wordsStartWith(words, [100, 65435, 0, 0, 0, 0], 96))
    return isNonPublicIPv4(embeddedV4(words, 6));
  if (wordsStartWith(words, [100, 65435, 1], 48))
    return true;
  if (!wordsStartWith(words, [8192], 3))
    return true;
  if (wordsStartWith(words, [8193, 0], 23))
    return true;
  if (wordsStartWith(words, [8193, 3512], 32))
    return true;
  if (wordsStartWith(words, [16383], 20))
    return true;
  if (wordsStartWith(words, [8194], 16))
    return isNonPublicIPv4(embeddedV4(words, 1));
  return false;
}
function isNonPublicIp(address) {
  const v4 = parseIPv4(address);
  if (v4)
    return isNonPublicIPv4(v4);
  const v6 = parseIPv6(address);
  if (v6)
    return isNonPublicIPv6(v6);
  return null;
}

// src/scan/url.ts
var OWN_HOSTS = ["deploychecklist.dev"];
var BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home.arpa",
  ".arpa",
  ".test",
  ".example",
  ".invalid",
  ".onion"
];
var MAX_URL_LENGTH = 2048;
function normalizeInput(raw) {
  const text = (raw ?? "").trim();
  if (!text)
    throw new ScanError("invalid_url", "Enter a URL to check, for example example.com.");
  if (text.length > MAX_URL_LENGTH)
    throw new ScanError("invalid_url", "The URL is longer than 2,048 characters.");
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  if (!hasScheme && /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(text) && !/^[^/:]+\.[^/:]+:\d/.test(text)) {
    throw new ScanError("invalid_url", "Only http:// and https:// URLs can be checked.");
  }
  let url;
  try {
    url = new URL(hasScheme ? text : `https://${text.replace(/^\/+/, "")}`);
  } catch {
    throw new ScanError("invalid_url", "That does not look like a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("invalid_url", "Only http:// and https:// URLs can be checked.");
  }
  url.hash = "";
  return url;
}
function bareHostname(url) {
  return url.hostname.toLowerCase().replace(/\.+$/, "");
}
function isOwnHost(hostname, extraOwnHosts = []) {
  const host = hostname.toLowerCase().replace(/\.+$/, "");
  return [...OWN_HOSTS, ...extraOwnHosts].some((own) => {
    const o = own.toLowerCase().replace(/\.+$/, "");
    return host === o || host.endsWith(`.${o}`);
  });
}
function assertFetchableUrl(url, extraOwnHosts = [], options = {}) {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("invalid_url", "Only http:// and https:// URLs can be checked.");
  }
  if (url.username || url.password) {
    throw new ScanError("invalid_url", "URLs with a username or password are not checked.");
  }
  if (url.hostname.startsWith(".") || url.hostname.includes("..")) {
    throw new ScanError("invalid_url", "That does not look like a valid hostname.");
  }
  const host = bareHostname(url);
  if (isOwnHost(host, extraOwnHosts)) {
    throw new ScanError("blocked_target", "Deploy Checklist does not scan its own hostname.");
  }
  if (options.allowLocal)
    return;
  if (url.port && url.port !== "80" && url.port !== "443") {
    throw new ScanError("blocked_target", "Only the standard ports 80 and 443 can be checked.");
  }
  if (host.startsWith("[") || parseIPv6(host) || parseIPv4(host) || /^[\d.]+$/.test(host)) {
    throw new ScanError("blocked_target", "IP addresses cannot be checked. Enter a domain name instead.");
  }
  if (host === "localhost" || BLOCKED_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    throw new ScanError("blocked_target", "Local and internal hostnames cannot be checked.");
  }
  if (!host.includes(".")) {
    throw new ScanError("invalid_url", "The hostname must be a full domain name, such as example.com.");
  }
}

// src/scan/dns.ts
var DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
var TYPE_A = 1;
var TYPE_AAAA = 28;
function addressesFromDoh(response) {
  return (response.Answer ?? []).filter((answer) => answer.type === TYPE_A || answer.type === TYPE_AAAA).map((answer) => String(answer.data ?? "").trim()).filter(Boolean);
}
function nonPublicAddresses(addresses) {
  return addresses.filter((address) => isNonPublicIp(address) !== false);
}
async function queryDoh(ctx, hostname, type) {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(hostname)}&type=${type}`;
  const remaining = ctx.deadline - ctx.now();
  if (remaining <= 0)
    throw new ScanError("timeout", "The check ran out of time.");
  takeSubrequest(ctx);
  let response;
  try {
    response = await ctx.fetch(url, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(Math.min(5000, remaining))
    });
  } catch (error) {
    if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
      throw new ScanError("timeout", `DNS lookup for ${hostname} timed out.`);
    }
    throw new ScanError("fetch_failed", `DNS lookup for ${hostname} failed.`);
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new ScanError("fetch_failed", `DNS lookup for ${hostname} failed (resolver returned ${response.status}).`);
  }
  try {
    return await response.json();
  } catch {
    throw new ScanError("fetch_failed", `DNS lookup for ${hostname} returned an unreadable answer.`);
  }
}
function assertPublicHost(ctx, hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const cached = ctx.dnsCache.get(host);
  if (cached)
    return cached;
  const verdict = (async () => {
    const [a, aaaa] = await Promise.all([queryDoh(ctx, host, "A"), queryDoh(ctx, host, "AAAA")]);
    if (a.Status === 3 && aaaa.Status === 3) {
      throw new ScanError("fetch_failed", `${host} does not exist in DNS (NXDOMAIN).`);
    }
    if (a.Status !== 0 && a.Status !== 3 || aaaa.Status !== 0 && aaaa.Status !== 3) {
      throw new ScanError("fetch_failed", `DNS lookup for ${host} did not complete cleanly (status A=${a.Status ?? "?"}, AAAA=${aaaa.Status ?? "?"}).`);
    }
    const addresses = [...addressesFromDoh(a), ...addressesFromDoh(aaaa)];
    if (addresses.length === 0) {
      throw new ScanError("fetch_failed", `${host} has no A or AAAA records, so there is nothing to fetch.`);
    }
    if (nonPublicAddresses(addresses).length > 0) {
      throw new ScanError("blocked_target", `${host} resolves to a private or reserved address, so it cannot be checked.`);
    }
  })();
  ctx.dnsCache.set(host, verdict);
  return verdict;
}
async function assertSafeUrl(ctx, url) {
  assertFetchableUrl(url, ctx.ownHosts, { allowLocal: ctx.allowLocal });
  if (ctx.allowLocal)
    return;
  await assertPublicHost(ctx, bareHostname(url));
}

// src/scan/fetch.ts
var REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
function isAbort(error) {
  return error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
}
async function readCapped(body, maxBytes) {
  if (!body)
    return { bytes: new Uint8Array(0), truncated: false };
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done)
        break;
      if (!value)
        continue;
      if (total + value.byteLength > maxBytes) {
        chunks.push(value.subarray(0, maxBytes - total));
        total = maxBytes;
        truncated = true;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    if (truncated)
      await reader.cancel().catch(() => {
        return;
      });
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes, truncated };
}
async function guardedFetch(ctx, input, options = {}) {
  const method = options.method ?? "GET";
  const maxRedirects = options.maxRedirects ?? LIMITS.maxRedirects;
  const maxBytes = options.maxBytes ?? LIMITS.htmlBytes;
  const hops = [];
  const seen = new Set;
  let current = new URL(input);
  current.hash = "";
  while (true) {
    await assertSafeUrl(ctx, current);
    const remaining = ctx.deadline - ctx.now();
    if (remaining <= 250)
      throw new ScanError("timeout", "The check ran out of time before it finished.");
    const signal = AbortSignal.timeout(Math.min(options.timeoutMs ?? LIMITS.fetchTimeoutMs, remaining));
    takeSubrequest(ctx);
    const started = ctx.now();
    let response;
    const sameOriginExtraHeaders = ctx.extraHeaders && ctx.extraHeadersOrigin && current.origin === ctx.extraHeadersOrigin ? ctx.extraHeaders : undefined;
    try {
      response = await ctx.fetch(current.toString(), {
        method,
        redirect: "manual",
        signal,
        headers: {
          "user-agent": USER_AGENT,
          accept: "*/*",
          ...sameOriginExtraHeaders,
          ...options.headers
        }
      });
    } catch (error) {
      if (isAbort(error))
        throw new ScanError("timeout", `${current.host} did not respond within ${Math.round(Math.min(options.timeoutMs ?? LIMITS.fetchTimeoutMs, remaining) / 1000)} seconds.`);
      throw new ScanError("fetch_failed", `Could not connect to ${current.host}.`);
    }
    const durationMs = ctx.now() - started;
    const location = response.headers.get("location") ?? undefined;
    seen.add(current.toString());
    if (REDIRECT_STATUSES.has(response.status) && location !== undefined && maxRedirects > 0) {
      await response.body?.cancel().catch(() => {
        return;
      });
      hops.push({ url: current.toString(), status: response.status, location, durationMs });
      let next;
      try {
        next = new URL(location, current);
      } catch {
        throw new ScanError("fetch_failed", `${current.host} redirected to an invalid Location: ${location.slice(0, 200)}`);
      }
      next.hash = "";
      const loop = seen.has(next.toString());
      const tooMany = hops.length >= maxRedirects;
      if (!loop && !tooMany && options.stopBefore?.(next)) {
        return { url: current.toString(), status: response.status, headers: response.headers, hops, body: new Uint8Array(0), truncated: false, loop: false, tooManyRedirects: false };
      }
      if (loop || tooMany) {
        return {
          url: current.toString(),
          status: response.status,
          headers: response.headers,
          hops,
          body: new Uint8Array(0),
          truncated: false,
          loop,
          tooManyRedirects: tooMany && !loop
        };
      }
      current = next;
      continue;
    }
    let body;
    try {
      body = method === "HEAD" ? { bytes: new Uint8Array(0), truncated: false } : await readCapped(response.body, maxBytes);
    } catch (error) {
      if (isAbort(error))
        throw new ScanError("timeout", `${current.host} took too long to send the response body.`);
      throw new ScanError("fetch_failed", `Reading the response from ${current.host} failed.`);
    }
    if (method === "HEAD")
      await response.body?.cancel().catch(() => {
        return;
      });
    hops.push({ url: current.toString(), status: response.status, location, durationMs });
    return {
      url: current.toString(),
      status: response.status,
      headers: response.headers,
      hops,
      body: body.bytes,
      truncated: body.truncated,
      loop: false,
      tooManyRedirects: false
    };
  }
}
function decodeText(bytes, contentType) {
  const charset = /charset=["']?([\w-]+)/i.exec(contentType ?? "")?.[1];
  if (charset) {
    try {
      return new TextDecoder(charset).decode(bytes);
    } catch {}
  }
  return new TextDecoder("utf-8").decode(bytes);
}

// src/scan/html.ts
var KEEP = new Set(["meta", "link", "base"]);
var HEAD_ELEMENTS = new Set(["html", "head", "title", "meta", "link", "base", "style", "script", "noscript", "template"]);
var RAW_TEXT = new Set(["script", "style", "noscript", "template", "textarea", "xmp", "iframe", "noembed", "noframes"]);
var NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "–",
  mdash: "—",
  hellip: "…",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  laquo: "«",
  raquo: "»",
  middot: "·",
  bull: "•",
  copy: "©",
  reg: "®",
  trade: "™",
  euro: "€",
  pound: "£",
  times: "×",
  vert: "|",
  verbar: "|"
};
function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]*);?/gi, (match, body) => {
    if (body[0] === "#") {
      const code = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(code) || code < 0 || code > 1114111)
        return match;
      try {
        return String.fromCodePoint(code);
      } catch {
        return match;
      }
    }
    const named = NAMED_ENTITIES[body.toLowerCase()];
    return named ?? match;
  });
}
function collapseWhitespace(text) {
  return text.replace(/\s+/g, " ").trim();
}
function parseAttributes(source) {
  const attrs = {};
  const pattern = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while (match = pattern.exec(source)) {
    const name = match[1].toLowerCase();
    if (name in attrs)
      continue;
    const value = match[2] ?? match[3] ?? match[4] ?? "";
    attrs[name] = decodeEntities(value);
  }
  return attrs;
}
function findTagEnd(html, from) {
  let quote = null;
  for (let i = from;i < html.length; i++) {
    const ch = html[i];
    if (quote) {
      if (ch === quote)
        quote = null;
    } else if (ch === '"' || ch === "'") {
      let j = i - 1;
      while (j >= from && /\s/.test(html[j]))
        j--;
      if (html[j] === "=")
        quote = ch;
    } else if (ch === ">") {
      return i;
    }
  }
  return -1;
}
function parseHtml(html) {
  const tags = [];
  let title = null;
  let titleCount = 0;
  let htmlAttrs = {};
  let h1Count = 0;
  let baseHref = null;
  let inHead = true;
  const lower = html.toLowerCase();
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf("<", i);
    if (lt === -1)
      break;
    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      i = end === -1 ? html.length : end + 3;
      continue;
    }
    if (html[lt + 1] === "!" || html[lt + 1] === "?") {
      const end = html.indexOf(">", lt + 2);
      i = end === -1 ? html.length : end + 1;
      continue;
    }
    if (html[lt + 1] === "/") {
      const match = /^<\/([a-zA-Z][a-zA-Z0-9-]*)/.exec(html.slice(lt, lt + 40));
      if (match && match[1].toLowerCase() === "head")
        inHead = false;
      const end = html.indexOf(">", lt + 2);
      i = end === -1 ? html.length : end + 1;
      continue;
    }
    const nameMatch = /^<([a-zA-Z][a-zA-Z0-9:-]*)/.exec(html.slice(lt, lt + 64));
    if (!nameMatch) {
      i = lt + 1;
      continue;
    }
    const name = nameMatch[1].toLowerCase();
    const attrStart = lt + nameMatch[0].length;
    const end = findTagEnd(html, attrStart);
    if (end === -1)
      break;
    const attrSource = html.slice(attrStart, end);
    i = end + 1;
    if (inHead && !HEAD_ELEMENTS.has(name))
      inHead = false;
    if (name === "html") {
      htmlAttrs = parseAttributes(attrSource);
    } else if (name === "h1") {
      h1Count++;
    } else if (name === "title") {
      const close = lower.indexOf("</title", i);
      const text = close === -1 ? html.slice(i) : html.slice(i, close);
      if (inHead) {
        titleCount++;
        if (title === null)
          title = collapseWhitespace(decodeEntities(text));
      }
      i = close === -1 ? html.length : close;
      continue;
    } else if (KEEP.has(name)) {
      const attrs = parseAttributes(attrSource);
      tags.push({ name, attrs, inHead });
      if (name === "base" && baseHref === null && attrs.href)
        baseHref = attrs.href;
    }
    if (RAW_TEXT.has(name) && !attrSource.trimEnd().endsWith("/")) {
      const close = lower.indexOf(`</${name}`, i);
      i = close === -1 ? html.length : close;
    }
  }
  const refresh = tags.find((tag) => tag.name === "meta" && tag.attrs["http-equiv"]?.toLowerCase() === "refresh");
  return {
    tags,
    title,
    titleCount,
    htmlAttrs,
    h1Count,
    baseHref,
    metaRefresh: refresh ? refresh.attrs.content ?? "" : null
  };
}
function metaByPrefix(parsed, prefix) {
  const out = {};
  for (const tag of parsed.tags) {
    if (tag.name !== "meta")
      continue;
    const key = (tag.attrs.property ?? tag.attrs.name ?? "").trim().toLowerCase();
    if (!key.startsWith(prefix) || key in out)
      continue;
    out[key] = (tag.attrs.content ?? "").trim();
  }
  return out;
}
function metaNamed(parsed, name) {
  const wanted = name.toLowerCase();
  return parsed.tags.filter((tag) => tag.name === "meta" && (tag.attrs.name ?? "").trim().toLowerCase() === wanted).map((tag) => (tag.attrs.content ?? "").trim());
}
function linksWithRel(parsed, rel) {
  const wanted = rel.toLowerCase();
  return parsed.tags.filter((tag) => tag.name === "link" && (tag.attrs.rel ?? "").toLowerCase().split(/\s+/).includes(wanted));
}
function documentBase(parsed, pageUrl) {
  if (parsed.baseHref) {
    try {
      return new URL(parsed.baseHref, pageUrl);
    } catch {}
  }
  return new URL(pageUrl);
}
function parseMetaRefresh(content) {
  const match = /^\s*(\d+(?:\.\d+)?)?\s*[;,]?\s*(?:url\s*=\s*)?(['"]?)(.*?)\2\s*$/i.exec(content);
  const seconds = match?.[1] ? Number(match[1]) : 0;
  const url = match?.[3]?.trim() || null;
  return { seconds, url };
}

// src/scan/image.ts
function u16be(b, o) {
  return b[o] << 8 | b[o + 1];
}
function u16le(b, o) {
  return b[o] | b[o + 1] << 8;
}
function u24le(b, o) {
  return b[o] | b[o + 1] << 8 | b[o + 2] << 16;
}
function u32be(b, o) {
  return (b[o] << 24 >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
}
function ascii(b, o, n) {
  return String.fromCharCode(...b.subarray(o, o + n));
}
function sniffJpeg(b) {
  let o = 2;
  while (o + 9 < b.length) {
    if (b[o] !== 255) {
      o++;
      continue;
    }
    const marker = b[o + 1];
    if (marker === 255) {
      o++;
      continue;
    }
    if (marker === 216 || marker === 1 || marker >= 208 && marker <= 215) {
      o += 2;
      continue;
    }
    if (marker === 217 || marker === 218)
      break;
    const length = u16be(b, o + 2);
    const isSof = marker >= 192 && marker <= 207 && marker !== 196 && marker !== 200 && marker !== 204;
    if (isSof)
      return { type: "jpeg", height: u16be(b, o + 5), width: u16be(b, o + 7) };
    if (length < 2)
      break;
    o += 2 + length;
  }
  return { type: "jpeg" };
}
function sniffWebp(b) {
  const chunk = ascii(b, 12, 4);
  if (chunk === "VP8 " && b.length >= 30) {
    if (b[23] === 157 && b[24] === 1 && b[25] === 42) {
      return { type: "webp", width: u16le(b, 26) & 16383, height: u16le(b, 28) & 16383 };
    }
  }
  if (chunk === "VP8L" && b.length >= 25 && b[20] === 47) {
    const bits = b[21] | b[22] << 8 | b[23] << 16 | b[24] << 24;
    return { type: "webp", width: (bits & 16383) + 1, height: (bits >>> 14 & 16383) + 1 };
  }
  if (chunk === "VP8X" && b.length >= 30) {
    return { type: "webp", width: u24le(b, 24) + 1, height: u24le(b, 27) + 1 };
  }
  return { type: "webp" };
}
function sniffAvif(b) {
  for (let o = 4;o + 20 <= b.length; o++) {
    if (b[o] === 105 && b[o + 1] === 115 && b[o + 2] === 112 && b[o + 3] === 101) {
      return { type: "avif", width: u32be(b, o + 8), height: u32be(b, o + 12) };
    }
  }
  return { type: "avif" };
}
function sniffImage(bytes) {
  const b = bytes;
  if (b.length >= 24 && b[0] === 137 && ascii(b, 1, 3) === "PNG" && ascii(b, 12, 4) === "IHDR") {
    return { type: "png", width: u32be(b, 16), height: u32be(b, 20) };
  }
  if (b.length >= 3 && b[0] === 255 && b[1] === 216 && b[2] === 255)
    return sniffJpeg(b);
  if (b.length >= 10 && (ascii(b, 0, 6) === "GIF87a" || ascii(b, 0, 6) === "GIF89a")) {
    return { type: "gif", width: u16le(b, 6), height: u16le(b, 8) };
  }
  if (b.length >= 16 && ascii(b, 0, 4) === "RIFF" && ascii(b, 8, 4) === "WEBP")
    return sniffWebp(b);
  if (b.length >= 12 && ascii(b, 4, 4) === "ftyp" && /^(avif|avis)$/.test(ascii(b, 8, 4)))
    return sniffAvif(b);
  if (b.length >= 6 && b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0) {
    return b.length >= 8 ? { type: "ico", width: b[6] || 256, height: b[7] || 256 } : { type: "ico" };
  }
  if (b.length >= 26 && ascii(b, 0, 2) === "BM") {
    const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
    return { type: "bmp", width: view.getInt32(18, true), height: Math.abs(view.getInt32(22, true)) };
  }
  const head = new TextDecoder().decode(b.subarray(0, 512)).trimStart().toLowerCase();
  if (head.startsWith("<svg") || head.startsWith("<?xml") && head.includes("<svg"))
    return { type: "svg" };
  return { type: null };
}

// src/scan/robots.ts
function parseRobots(text) {
  const groups = [];
  const sitemaps = [];
  let invalidLines = 0;
  let current = null;
  let lastWasAgent = false;
  for (const rawLine of text.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line)
      continue;
    const colon = line.indexOf(":");
    if (colon === -1) {
      invalidLines++;
      continue;
    }
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === "user-agent" || key === "useragent" || key === "user agent") {
      if (!current || !lastWasAgent) {
        current = { userAgents: [], rules: [] };
        groups.push(current);
      }
      current.userAgents.push(value);
      lastWasAgent = true;
      continue;
    }
    if (key === "allow" || key === "disallow" || key === "dissallow" || key === "disalow") {
      lastWasAgent = false;
      if (!current) {
        invalidLines++;
        continue;
      }
      current.rules.push({ type: key === "allow" ? "allow" : "disallow", path: value });
      continue;
    }
    if (key === "sitemap" || key === "site-map") {
      if (value)
        sitemaps.push(value);
      continue;
    }
    if (key === "crawl-delay" || key === "host" || key === "clean-param" || key === "request-rate") {
      lastWasAgent = false;
      continue;
    }
    invalidLines++;
  }
  return { groups, sitemaps, invalidLines };
}
function normalizeRobotsPath(path) {
  let out = "";
  for (let i = 0;i < path.length; i++) {
    const ch = path[i];
    if (ch === "%" && /^[0-9a-fA-F]{2}$/.test(path.slice(i + 1, i + 3))) {
      out += `%${path.slice(i + 1, i + 3).toUpperCase()}`;
      i += 2;
    } else if (ch.charCodeAt(0) > 126 || ch === " ") {
      out += encodeURIComponent(ch);
    } else {
      out += ch;
    }
  }
  return out;
}
function patternMatches(pattern, path) {
  const normalizedPattern = normalizeRobotsPath(pattern);
  const anchored = normalizedPattern.endsWith("$");
  const pat = anchored ? normalizedPattern.slice(0, -1) : normalizedPattern;
  const text = normalizeRobotsPath(path);
  let p = 0;
  let t = 0;
  let starP = -1;
  let starT = 0;
  while (t < text.length) {
    if (p < pat.length && pat[p] === "*") {
      starP = p++;
      starT = t;
    } else if (p < pat.length && pat[p] === text[t]) {
      p++;
      t++;
    } else if (!anchored && p === pat.length) {
      return true;
    } else if (starP !== -1) {
      p = starP + 1;
      t = ++starT;
    } else {
      return false;
    }
  }
  while (p < pat.length && pat[p] === "*")
    p++;
  return p === pat.length;
}
function groupsFor(parsed, userAgent) {
  const token = userAgent.toLowerCase();
  const specific = parsed.groups.filter((group) => group.userAgents.some((agent) => agent.toLowerCase() === token));
  if (specific.length)
    return specific;
  return parsed.groups.filter((group) => group.userAgents.some((agent) => agent.trim() === "*"));
}
function isAllowed(parsed, userAgent, path) {
  if (path === "/robots.txt")
    return { allowed: true, rule: null };
  const rules = groupsFor(parsed, userAgent).flatMap((group) => group.rules);
  let best = null;
  let bestLength = -1;
  for (const rule of rules) {
    if (rule.path === "")
      continue;
    if (!patternMatches(rule.path, path))
      continue;
    const length = normalizeRobotsPath(rule.path).length;
    if (length > bestLength || length === bestLength && rule.type === "allow" && best?.type === "disallow") {
      best = rule;
      bestLength = length;
    }
  }
  return { allowed: best ? best.type === "allow" : true, rule: best };
}

// src/scan/page.ts
function looksLikeHtml(contentType, text) {
  if (contentType && /html|xhtml/i.test(contentType))
    return true;
  if (contentType && !/text\/plain|octet-stream/i.test(contentType))
    return false;
  return /^\s*(<!doctype html|<html|<head)/i.test(text.slice(0, 1024));
}
function getPage(ctx, url) {
  return memoize(ctx, `page:${url}`, async () => {
    const response = await guardedFetch(ctx, url, {
      headers: { accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8" },
      maxBytes: LIMITS.htmlBytes
    });
    const contentType = response.headers.get("content-type");
    const redirected = response.loop || response.tooManyRedirects;
    const text = redirected ? "" : decodeText(response.body, contentType);
    const isHtml = !redirected && looksLikeHtml(contentType, text);
    return {
      requestedUrl: url.toString(),
      finalUrl: response.url,
      status: response.status,
      headers: response.headers,
      contentType,
      hops: response.hops,
      loop: response.loop,
      tooManyRedirects: response.tooManyRedirects,
      isHtml,
      truncated: response.truncated,
      html: isHtml ? text : "",
      parsed: parseHtml(isHtml ? text : "")
    };
  });
}
function getRobots(ctx, origin) {
  const robotsUrl = new URL("/robots.txt", origin).toString();
  return memoize(ctx, `robots:${robotsUrl}`, async () => {
    const response = await guardedFetch(ctx, robotsUrl, {
      headers: { accept: "text/plain,*/*;q=0.8" },
      maxBytes: LIMITS.robotsBytes,
      maxRedirects: 5
    });
    const ok = response.status >= 200 && response.status < 300 && !response.loop && !response.tooManyRedirects;
    const text = ok ? decodeText(response.body, response.headers.get("content-type")) : "";
    const isHtml = ok && looksLikeHtml(response.headers.get("content-type"), text) && /<html|<body|<!doctype/i.test(text.slice(0, 2048));
    const sizeHeader = Number(response.headers.get("content-length"));
    return {
      robotsUrl,
      finalUrl: response.url,
      status: response.status,
      found: ok,
      isHtml,
      size: response.truncated && Number.isFinite(sizeHeader) && sizeHeader > 0 ? sizeHeader : response.body.byteLength,
      truncated: response.truncated,
      text,
      parsed: parseRobots(isHtml ? "" : text)
    };
  });
}
function probeImage(ctx, url) {
  return memoize(ctx, `image:${url}`, async () => {
    if (url.startsWith("data:")) {
      const contentType = /^data:([^;,]+)/.exec(url)?.[1] ?? null;
      return { url, status: null, contentType, error: "Inline data: URL (not fetched)." };
    }
    try {
      const response = await guardedFetch(ctx, url, {
        headers: { accept: "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5", range: `bytes=0-${LIMITS.imageProbeBytes - 1}` },
        maxBytes: LIMITS.imageProbeBytes,
        maxRedirects: 5
      });
      const contentType = response.headers.get("content-type");
      const range = /\/(\d+)\s*$/.exec(response.headers.get("content-range") ?? "");
      const length = Number(response.headers.get("content-length"));
      let bytes;
      if (range)
        bytes = Number(range[1]);
      else if (response.status === 200 && !response.truncated)
        bytes = response.body.byteLength;
      else if (response.status === 200 && Number.isFinite(length) && length > 0)
        bytes = length;
      const ok = response.status >= 200 && response.status < 300;
      const info = ok ? sniffImage(response.body) : { type: null };
      return {
        url,
        finalUrl: response.url !== url ? response.url : undefined,
        status: response.status,
        contentType,
        bytes,
        type: info.type,
        width: "width" in info ? info.width : undefined,
        height: "height" in info ? info.height : undefined
      };
    } catch (error) {
      return { url, status: null, contentType: null, error: error instanceof Error ? error.message : "Fetch failed." };
    }
  });
}
async function gunzipCapped(bytes, maxBytes) {
  const source = new Response(bytes.slice().buffer).body;
  if (!source)
    return { bytes: new Uint8Array(0), truncated: false };
  return readCapped(source.pipeThrough(new DecompressionStream("gzip")), maxBytes);
}

// src/scan/result.ts
var RANK = { info: 0, pass: 1, warn: 2, fail: 3 };
function worstStatus(findings) {
  let worst = "info";
  for (const finding of findings)
    if (RANK[finding.status] > RANK[worst])
      worst = finding.status;
  return worst;
}
function toResult(tool, input, output, checkedAt) {
  return {
    ok: true,
    tool,
    input: input.toString(),
    ...output.finalUrl ? { finalUrl: output.finalUrl } : {},
    checkedAt: checkedAt.toISOString(),
    status: worstStatus(output.findings),
    summary: output.summary,
    findings: output.findings,
    data: output.data
  };
}
function toError(error, tool) {
  if (error instanceof ScanError) {
    return { ok: false, ...tool ? { tool } : {}, error: { code: error.code, message: error.message } };
  }
  return {
    ok: false,
    ...tool ? { tool } : {},
    error: { code: "internal", message: "Something went wrong while running this check." }
  };
}
function plural(count, one, many = `${one}s`) {
  return `${count} ${count === 1 ? one : many}`;
}

// src/scan/tools/social.ts
function resolveAgainst(page, value) {
  try {
    return new URL(value, documentBase(page.parsed, page.finalUrl)).toString();
  } catch {
    return null;
  }
}
function isAbsoluteHttpUrl(value) {
  return /^https?:\/\//i.test(value.trim());
}
function formatBytes(bytes) {
  if (bytes < 1024)
    return `${bytes} B`;
  if (bytes < 1024 * 1024)
    return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
function imageBasicsFindings(prefix, label, probe) {
  const findings = [];
  const cl = "social-preview";
  if (probe.status === null) {
    if (probe.url.startsWith("data:")) {
      findings.push({ id: `${prefix}-data-url`, status: "fail", title: `${label} is an inline data: URL, which link-preview crawlers do not load.`, detail: "Host the image at a public https:// URL.", checklistId: cl });
    } else {
      findings.push({ id: `${prefix}-unreachable`, status: "fail", title: `${label} could not be fetched: ${probe.error ?? "request failed"}`, detail: "Make the image URL publicly reachable over HTTPS.", checklistId: cl });
    }
    return findings;
  }
  if (probe.status < 200 || probe.status >= 300) {
    findings.push({ id: `${prefix}-broken`, status: "fail", title: `${label} returns HTTP ${probe.status}.`, detail: "Point the tag at an image URL that returns 200.", checklistId: cl });
    return findings;
  }
  const contentType = (probe.contentType ?? "").toLowerCase();
  if (!contentType.startsWith("image/") && !probe.type) {
    findings.push({ id: `${prefix}-not-image`, status: "fail", title: `${label} is served as ${probe.contentType ?? "an unknown type"}, not as an image.`, detail: "Serve the file with an image/* Content-Type.", checklistId: cl });
    return findings;
  }
  if (probe.type === "svg" || contentType.includes("svg")) {
    findings.push({ id: `${prefix}-svg`, status: "fail", title: `${label} is an SVG; Facebook, X and LinkedIn do not render SVG previews.`, detail: "Export a 1200×630 PNG or JPEG and use that instead.", checklistId: cl });
  } else if (probe.type === "avif" || contentType.includes("avif")) {
    findings.push({ id: `${prefix}-avif`, status: "warn", title: `${label} is AVIF, which several preview crawlers do not support.`, detail: "Use PNG or JPEG for link previews.", checklistId: cl });
  }
  if (probe.bytes !== undefined) {
    if (probe.bytes > 8 * 1024 * 1024) {
      findings.push({ id: `${prefix}-too-heavy`, status: "fail", title: `${label} is ${formatBytes(probe.bytes)}; Facebook rejects images over 8 MB.`, detail: "Compress it to a few hundred KB.", checklistId: cl });
    } else if (probe.bytes > 5 * 1024 * 1024) {
      findings.push({ id: `${prefix}-heavy`, status: "warn", title: `${label} is ${formatBytes(probe.bytes)}; X rejects images over 5 MB.`, detail: "Compress it to a few hundred KB.", checklistId: cl });
    } else if (probe.bytes > 1024 * 1024) {
      findings.push({ id: `${prefix}-large-file`, status: "info", title: `${label} is ${formatBytes(probe.bytes)}.`, detail: "Smaller files (under about 300 KB) load faster in previews.", checklistId: cl });
    }
  }
  return findings;
}
function dimensionsText(probe) {
  return probe.width && probe.height ? `${probe.width}×${probe.height}` : null;
}

// src/scan/tools/open-graph.ts
var CL = "social-preview";
function pageStatusFinding(page, id) {
  if (page.loop || page.tooManyRedirects) {
    return { id: `${id}-redirects`, status: "fail", title: "The URL never settles on a page because the redirects loop or run too long.", detail: "Fix the redirect chain first; crawlers cannot read tags from it.", checklistId: "https-redirects" };
  }
  if (page.status < 200 || page.status >= 300) {
    return { id: `${id}-page-status`, status: "fail", title: `The page returns HTTP ${page.status}, so crawlers treat it as an error page.`, detail: "Check a URL that returns 200.", checklistId: "production-url" };
  }
  if (!page.isHtml) {
    return { id: `${id}-not-html`, status: "fail", title: `The URL returns ${page.contentType ?? "a non-HTML response"}, not an HTML page.`, detail: "Check the URL of an HTML page." };
  }
  return null;
}
async function runOpenGraph(ctx, input) {
  const page = await getPage(ctx, input);
  const tags = metaByPrefix(page.parsed, "og:");
  const findings = [];
  const statusFinding = pageStatusFinding(page, "og");
  if (statusFinding)
    findings.push(statusFinding);
  const required = [
    ["og:title", "warn", 'Without it, platforms fall back to the <title> tag. Add <meta property="og:title" content="…">.'],
    ["og:description", "warn", 'Without it, platforms pick their own snippet or show none. Add <meta property="og:description" content="…">.'],
    ["og:url", "info", 'Add <meta property="og:url"> with the canonical URL so shares of variants count as one page.'],
    ["og:type", "info", 'Add <meta property="og:type" content="website"> (or "article"); Facebook assumes "website" when it is missing.']
  ];
  if (!page.isHtml || page.status >= 400) {} else {
    let image;
    const imageValue = tags["og:image"] ?? tags["og:image:url"] ?? tags["og:image:secure_url"];
    if (!imageValue) {
      findings.push({ id: "og-image-missing", status: "fail", title: "og:image is missing, so shared links show no preview image.", detail: 'Add <meta property="og:image" content="https://…/share.png"> pointing at a 1200×630 PNG or JPEG.', checklistId: CL });
    } else {
      const resolved = resolveAgainst(page, imageValue);
      if (!isAbsoluteHttpUrl(imageValue)) {
        findings.push({ id: "og-image-relative", status: "warn", title: `og:image is a relative URL (${imageValue}).`, detail: "The Open Graph protocol needs an absolute URL; some crawlers do not resolve relative ones.", checklistId: CL });
      }
      if (resolved) {
        image = await probeImage(ctx, resolved);
        findings.push(...imageBasicsFindings("og-image", "og:image", image));
        const dims = dimensionsText(image);
        if (image.width && image.height) {
          const ratio = image.width / image.height;
          if (image.width < 200 || image.height < 200) {
            findings.push({ id: "og-image-too-small", status: "fail", title: `og:image is ${dims}; Facebook requires at least 200×200.`, detail: "Use a 1200×630 image.", checklistId: CL });
          } else if (image.width < 600 || image.height < 315) {
            findings.push({ id: "og-image-small", status: "warn", title: `og:image is ${dims}; images under 600×315 show as a small thumbnail.`, detail: "Use 1200×630 for a full-width preview.", checklistId: CL });
          } else if (Math.abs(ratio - 1.91) > 0.15) {
            findings.push({ id: "og-image-ratio", status: "info", title: `og:image is ${dims} (ratio ${ratio.toFixed(2)}:1); previews crop to about 1.91:1.`, detail: "Use 1200×630 so nothing important is cropped.", checklistId: CL });
          } else {
            findings.push({ id: "og-image-ok", status: "pass", title: `og:image is ${dims}, a good fit for link previews (1200×630 recommended).`, checklistId: CL });
          }
          const declaredW = Number(tags["og:image:width"]);
          const declaredH = Number(tags["og:image:height"]);
          if (declaredW && declaredH && (declaredW !== image.width || declaredH !== image.height)) {
            findings.push({ id: "og-image-declared-size", status: "info", title: `og:image:width/height say ${declaredW}×${declaredH} but the file is ${dims}.`, detail: "Update the declared size or remove the tags.", checklistId: CL });
          }
        } else if (image.status !== null && image.status >= 200 && image.status < 300 && image.type !== "svg") {
          findings.push({ id: "og-image-size-unknown", status: "info", title: "The og:image dimensions could not be read from the first bytes of the file.", detail: "Check that it is a PNG, JPEG, WebP or GIF of about 1200×630.", checklistId: CL });
        }
      }
      if (!tags["og:image:alt"]) {
        findings.push({ id: "og-image-alt-missing", status: "info", title: "og:image:alt is not set.", detail: "Add a short description of the image for screen-reader users on platforms that show it.", checklistId: CL });
      }
    }
    for (const [key, status, detail] of required) {
      if (tags[key])
        continue;
      findings.push({ id: `${key.replace(":", "-")}-missing`, status, title: `${key} is missing.`, detail, checklistId: CL });
    }
    if (tags["og:title"] && tags["og:description"] && tags["og:image"]) {
      findings.unshift({ id: "og-core-present", status: "pass", title: "og:title, og:description and og:image are all set.", checklistId: CL });
    }
    const canonical = linksWithRel(page.parsed, "canonical")[0]?.attrs.href;
    if (tags["og:url"] && canonical) {
      const ogUrl = resolveAgainst(page, tags["og:url"]);
      const canonicalUrl = resolveAgainst(page, canonical);
      if (ogUrl && canonicalUrl && ogUrl !== canonicalUrl) {
        findings.push({ id: "og-url-mismatch", status: "info", title: `og:url (${ogUrl}) differs from the canonical URL (${canonicalUrl}).`, detail: "Use the same URL in both so shares and search point at one page.", checklistId: "canonical-tags" });
      }
    }
    const present = Object.keys(tags).length;
    return {
      finalUrl: page.finalUrl,
      summary: present ? `Found ${present} Open Graph tag${present === 1 ? "" : "s"}${tags["og:image"] ? "" : ", but no og:image"}.` : "The page has no Open Graph tags.",
      findings,
      data: { tags, ...image ? { image: { url: image.url, status: image.status, contentType: image.contentType, bytes: image.bytes, width: image.width, height: image.height, type: image.type } } : {} }
    };
  }
  return { finalUrl: page.finalUrl, summary: "The page could not be read for Open Graph tags.", findings, data: { tags } };
}

// src/scan/tools/canonical.ts
var CL2 = "canonical-tags";
function canonicalFromLinkHeader(value) {
  if (!value)
    return null;
  const pattern = /<([^>]*)>\s*((?:;\s*[^;,]+)*)/g;
  let match;
  while (match = pattern.exec(value)) {
    const params = match[2] ?? "";
    if (/;\s*rel\s*=\s*"?([^";,]*\s)?canonical(\s[^";,]*)?"?/i.test(params))
      return match[1].trim();
  }
  return null;
}
function sameUrl(a, b) {
  try {
    const x = new URL(a);
    const y = new URL(b);
    x.hash = "";
    y.hash = "";
    return x.toString() === y.toString();
  } catch {
    return false;
  }
}
async function runCanonical(ctx, input) {
  const page = await getPage(ctx, input);
  const findings = [];
  const statusFinding = pageStatusFinding(page, "canonical");
  if (statusFinding)
    findings.push(statusFinding);
  const links = linksWithRel(page.parsed, "canonical");
  const headLinks = links.filter((l) => l.inHead);
  const raw = (headLinks[0] ?? links[0])?.attrs.href?.trim() ?? null;
  const canonical = raw ? resolveAgainst(page, raw) : null;
  const headerRaw = canonicalFromLinkHeader(page.headers.get("link"));
  const headerCanonical = headerRaw ? resolveAgainst(page, headerRaw) : null;
  const absolute = raw ? /^https?:\/\//i.test(raw) : false;
  const selfReferencing = canonical ? sameUrl(canonical, page.finalUrl) : false;
  let canonicalStatus;
  if (page.isHtml && page.status < 400) {
    if (!links.length && !headerCanonical) {
      findings.push({ id: "canonical-missing", status: "warn", title: "The page has no canonical URL.", detail: `Add <link rel="canonical" href="${page.finalUrl}"> so duplicates (tracking parameters, http/https, trailing slashes) consolidate to one URL.`, checklistId: CL2 });
    }
    if (links.length > 1) {
      const distinct = new Set(links.map((l) => resolveAgainst(page, l.attrs.href ?? "") ?? ""));
      findings.push({
        id: "canonical-multiple",
        status: distinct.size > 1 ? "fail" : "warn",
        title: distinct.size > 1 ? `The page declares ${links.length} different canonical URLs; Google ignores them all.` : `The page declares the canonical URL ${links.length} times.`,
        detail: 'Keep exactly one <link rel="canonical"> in the <head>.',
        checklistId: CL2
      });
    }
    if (links.length && !headLinks.length) {
      findings.push({ id: "canonical-in-body", status: "fail", title: "The canonical link is outside the <head>, where Google ignores it.", detail: 'Move <link rel="canonical"> into the <head>, before any body content (an invalid element such as <img> or <div> in the head closes it early).', checklistId: CL2 });
    }
    if (raw && !canonical) {
      findings.push({ id: "canonical-invalid", status: "fail", title: `The canonical href "${raw}" is not a valid URL.`, detail: "Use a full absolute URL.", checklistId: CL2 });
    }
    if (raw && canonical && !absolute) {
      findings.push({ id: "canonical-relative", status: "info", title: `The canonical URL is relative (${raw}).`, detail: `Google accepts it, but an absolute URL (${canonical}) avoids mistakes on mirrored hosts.`, checklistId: CL2 });
    }
    if (canonical) {
      const target = new URL(canonical);
      const final = new URL(page.finalUrl);
      if (selfReferencing) {
        canonicalStatus = page.status;
        findings.push({ id: "canonical-self", status: "pass", title: "The canonical URL points at this page.", checklistId: CL2 });
      } else {
        try {
          const response = await guardedFetch(ctx, canonical, { maxRedirects: 0, maxBytes: 1024 });
          canonicalStatus = response.status;
        } catch {
          canonicalStatus = null;
        }
        const onlySlash = target.origin === final.origin && target.pathname.replace(/\/$/, "") === final.pathname.replace(/\/$/, "") && target.search === final.search;
        findings.push({
          id: onlySlash ? "canonical-slash-mismatch" : "canonical-other",
          status: onlySlash ? "warn" : "info",
          title: onlySlash ? `The canonical URL differs from this page only by a trailing slash (${canonical}).` : `The canonical URL points at a different page: ${canonical}.`,
          detail: onlySlash ? "Pick one form, redirect the other to it, and use it in the canonical tag." : "Fine for duplicates; if this page should rank on its own, make the canonical point at itself.",
          checklistId: CL2
        });
        if (target.hostname !== final.hostname) {
          findings.push({ id: "canonical-cross-host", status: "info", title: `The canonical URL is on another host (${target.hostname}).`, detail: "Make sure that is intended; Google then indexes the other host instead of this one.", checklistId: CL2 });
        }
        if (canonicalStatus === null) {
          findings.push({ id: "canonical-unreachable", status: "warn", title: "The canonical URL could not be fetched.", detail: "Make sure it is publicly reachable.", checklistId: CL2 });
        } else if (canonicalStatus !== undefined && canonicalStatus >= 300 && canonicalStatus < 400) {
          findings.push({ id: "canonical-redirects", status: "warn", title: `The canonical URL redirects (HTTP ${canonicalStatus}).`, detail: "Point the canonical at the final URL, not at one that redirects.", checklistId: CL2 });
        } else if (canonicalStatus !== undefined && canonicalStatus >= 400) {
          findings.push({ id: "canonical-broken", status: "fail", title: `The canonical URL returns HTTP ${canonicalStatus}.`, detail: "Point the canonical at a page that returns 200.", checklistId: CL2 });
        }
      }
      if (target.protocol === "http:" && final.protocol === "https:") {
        findings.push({ id: "canonical-http", status: "warn", title: "The canonical URL uses http:// on an HTTPS page.", detail: "Use the https:// URL.", checklistId: CL2 });
      }
    }
    if (headerCanonical && canonical && !sameUrl(headerCanonical, canonical)) {
      findings.push({ id: "canonical-header-conflict", status: "fail", title: `The Link header canonical (${headerCanonical}) disagrees with the HTML canonical (${canonical}).`, detail: "Send one canonical URL; conflicting signals may make Google ignore both.", checklistId: CL2 });
    } else if (headerCanonical && !canonical) {
      findings.push({ id: "canonical-header-only", status: "pass", title: `A canonical URL is set in the Link header: ${headerCanonical}.`, checklistId: CL2 });
    }
  }
  return {
    finalUrl: page.finalUrl,
    summary: canonical ? selfReferencing ? "The page has a self-referencing canonical URL." : `The canonical URL points elsewhere: ${canonical}.` : headerCanonical ? `The canonical URL is set only in the Link header: ${headerCanonical}.` : "No canonical URL was found.",
    findings,
    data: { canonical, raw, count: links.length, absolute, selfReferencing, ...canonicalStatus !== undefined ? { canonicalStatus } : {}, headerCanonical }
  };
}

// src/scan/domain.ts
var MULTI_LABEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "me.uk",
  "ltd.uk",
  "plc.uk",
  "net.uk",
  "sch.uk",
  "ac.uk",
  "gov.uk",
  "nhs.uk",
  "police.uk",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "gov.au",
  "asn.au",
  "id.au",
  "co.nz",
  "net.nz",
  "org.nz",
  "ac.nz",
  "govt.nz",
  "geek.nz",
  "gen.nz",
  "kiwi.nz",
  "co.in",
  "net.in",
  "org.in",
  "firm.in",
  "gen.in",
  "ind.in",
  "ac.in",
  "edu.in",
  "res.in",
  "gov.in",
  "nic.in",
  "co.jp",
  "ne.jp",
  "or.jp",
  "ac.jp",
  "go.jp",
  "gr.jp",
  "ed.jp",
  "ad.jp",
  "co.kr",
  "or.kr",
  "ne.kr",
  "ac.kr",
  "go.kr",
  "re.kr",
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "ac.cn",
  "com.hk",
  "org.hk",
  "net.hk",
  "edu.hk",
  "gov.hk",
  "com.tw",
  "org.tw",
  "net.tw",
  "edu.tw",
  "gov.tw",
  "idv.tw",
  "com.sg",
  "org.sg",
  "net.sg",
  "edu.sg",
  "gov.sg",
  "com.my",
  "net.my",
  "org.my",
  "edu.my",
  "gov.my",
  "com.ph",
  "net.ph",
  "org.ph",
  "edu.ph",
  "gov.ph",
  "co.id",
  "or.id",
  "ac.id",
  "go.id",
  "web.id",
  "my.id",
  "biz.id",
  "co.th",
  "in.th",
  "ac.th",
  "go.th",
  "or.th",
  "com.vn",
  "net.vn",
  "org.vn",
  "edu.vn",
  "gov.vn",
  "com.pk",
  "net.pk",
  "org.pk",
  "edu.pk",
  "gov.pk",
  "com.bd",
  "net.bd",
  "org.bd",
  "edu.bd",
  "gov.bd",
  "com.np",
  "org.np",
  "edu.np",
  "gov.np",
  "com.lk",
  "org.lk",
  "edu.lk",
  "gov.lk",
  "com.br",
  "net.br",
  "org.br",
  "gov.br",
  "edu.br",
  "art.br",
  "blog.br",
  "eco.br",
  "ind.br",
  "tec.br",
  "app.br",
  "com.mx",
  "org.mx",
  "net.mx",
  "edu.mx",
  "gob.mx",
  "com.ar",
  "net.ar",
  "org.ar",
  "gob.ar",
  "edu.ar",
  "com.co",
  "net.co",
  "org.co",
  "edu.co",
  "gov.co",
  "com.pe",
  "net.pe",
  "org.pe",
  "edu.pe",
  "gob.pe",
  "com.uy",
  "org.uy",
  "edu.uy",
  "gub.uy",
  "com.ve",
  "org.ve",
  "net.ve",
  "com.ec",
  "org.ec",
  "net.ec",
  "co.cr",
  "or.cr",
  "ac.cr",
  "com.tr",
  "net.tr",
  "org.tr",
  "edu.tr",
  "gov.tr",
  "gen.tr",
  "com.pl",
  "net.pl",
  "org.pl",
  "edu.pl",
  "gov.pl",
  "com.ua",
  "net.ua",
  "org.ua",
  "in.ua",
  "kiev.ua",
  "gov.ua",
  "co.il",
  "org.il",
  "net.il",
  "ac.il",
  "gov.il",
  "muni.il",
  "com.sa",
  "net.sa",
  "org.sa",
  "edu.sa",
  "gov.sa",
  "co.ae",
  "net.ae",
  "org.ae",
  "ac.ae",
  "gov.ae",
  "com.eg",
  "net.eg",
  "org.eg",
  "edu.eg",
  "gov.eg",
  "co.za",
  "net.za",
  "org.za",
  "web.za",
  "gov.za",
  "ac.za",
  "com.ng",
  "net.ng",
  "org.ng",
  "edu.ng",
  "gov.ng",
  "co.ke",
  "or.ke",
  "ne.ke",
  "ac.ke",
  "go.ke",
  "com.gh",
  "org.gh",
  "edu.gh",
  "gov.gh",
  "co.tz",
  "or.tz",
  "ac.tz",
  "go.tz",
  "co.ug",
  "or.ug",
  "ac.ug",
  "go.ug",
  "com.cy",
  "net.cy",
  "org.cy",
  "com.gr",
  "net.gr",
  "org.gr",
  "edu.gr",
  "gov.gr",
  "com.pt",
  "org.pt",
  "edu.pt",
  "gov.pt",
  "com.es",
  "org.es",
  "nom.es",
  "edu.es",
  "gob.es",
  "co.at",
  "or.at",
  "ac.at",
  "gv.at",
  "co.hu",
  "org.hu",
  "com.ru",
  "net.ru",
  "org.ru",
  "msk.ru",
  "spb.ru"
]);
var PLATFORM_SUFFIXES = new Set([
  "github.io",
  "gitlab.io",
  "vercel.app",
  "netlify.app",
  "pages.dev",
  "workers.dev",
  "herokuapp.com",
  "onrender.com",
  "fly.dev",
  "web.app",
  "firebaseapp.com",
  "azurewebsites.net",
  "appspot.com",
  "up.railway.app",
  "surge.sh",
  "glitch.me",
  "replit.app",
  "deno.dev",
  "framer.website",
  "webflow.io",
  "wixsite.com",
  "blogspot.com",
  "wordpress.com",
  "myshopify.com",
  "carrd.co",
  "notion.site"
]);
function registrableDomain(hostname) {
  const labels = hostname.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (labels.length <= 2)
    return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_LABEL_SUFFIXES.has(lastTwo))
    return labels.slice(-3).join(".");
  return lastTwo;
}
function platformSuffix(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  for (const suffix of PLATFORM_SUFFIXES) {
    if (host.endsWith(`.${suffix}`))
      return suffix;
  }
  return null;
}
function rdapBaseFor(bootstrap, tld) {
  const wanted = tld.toLowerCase();
  for (const [tlds, urls] of bootstrap.services ?? []) {
    if (!tlds.some((t) => t.toLowerCase() === wanted))
      continue;
    const url = urls.find((u) => u.startsWith("https://")) ?? urls[0];
    if (!url)
      return null;
    return url.endsWith("/") ? url : `${url}/`;
  }
  return null;
}
function vcardName(entity) {
  const entries = entity.vcardArray?.[1];
  if (!Array.isArray(entries))
    return;
  for (const entry of entries) {
    if (Array.isArray(entry) && (entry[0] === "fn" || entry[0] === "org") && typeof entry[3] === "string" && entry[3].trim()) {
      return entry[3].trim();
    }
  }
  return;
}
function isoOrUndefined(value) {
  if (!value)
    return;
  const time = Date.parse(value);
  return Number.isNaN(time) ? undefined : new Date(time).toISOString();
}
function parseRdapDomain(rdap, now) {
  const event = (action) => isoOrUndefined(rdap.events?.find((e) => (e.eventAction ?? "").toLowerCase() === action)?.eventDate);
  const registrarEntity = (rdap.entities ?? []).find((e) => (e.roles ?? []).map((r) => r.toLowerCase()).includes("registrar"));
  const registrar = registrarEntity ? vcardName(registrarEntity) ?? registrarEntity.handle : undefined;
  const registrarIanaId = registrarEntity?.publicIds?.find((p) => (p.type ?? "").toLowerCase().includes("iana"))?.identifier;
  const expires = event("expiration");
  const facts = {
    registrar: registrar || undefined,
    registrarIanaId,
    created: event("registration"),
    updated: event("last changed"),
    expires,
    status: (rdap.status ?? []).map((s) => s.toLowerCase()),
    nameservers: (rdap.nameservers ?? []).map((ns) => (ns.ldhName ?? "").toLowerCase()).filter(Boolean),
    dnssec: rdap.secureDNS?.delegationSigned
  };
  if (expires)
    facts.daysLeft = Math.floor((Date.parse(expires) - now) / 86400000);
  return facts;
}

// src/scan/tools/domain-expiry.ts
var IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
var BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
var CL3 = "dns-domain";
var bootstrapCache = null;
async function fetchJson(ctx, url, accept) {
  const response = await guardedFetch(ctx, url, { headers: { accept }, maxBytes: LIMITS.jsonBytes, maxRedirects: 5 });
  if (response.status < 200 || response.status >= 300)
    return { status: response.status, json: null, finalUrl: response.url };
  try {
    return { status: response.status, json: JSON.parse(decodeText(response.body, "utf-8")), finalUrl: response.url };
  } catch {
    throw new ScanError("fetch_failed", `${new URL(url).host} returned a response that is not valid JSON.`);
  }
}
async function getBootstrap(ctx) {
  if (bootstrapCache && ctx.now() - bootstrapCache.fetchedAt < BOOTSTRAP_TTL_MS)
    return bootstrapCache.data;
  const { status, json } = await fetchJson(ctx, IANA_BOOTSTRAP_URL, "application/json");
  if (!json || !Array.isArray(json.services)) {
    throw new ScanError("fetch_failed", `The IANA RDAP bootstrap file could not be loaded (HTTP ${status}).`);
  }
  bootstrapCache = { fetchedAt: ctx.now(), data: json };
  return json;
}
function endSentence(text) {
  return /[.!?]$/.test(text) ? text : `${text}.`;
}
var PROBLEM_STATUSES = {
  "redemption period": "The domain has expired and is in the redemption period; renew it with your registrar now.",
  "pending delete": "The domain is about to be deleted and released; contact your registrar immediately.",
  "client hold": "The registrar has put the domain on hold, so it does not resolve. Contact your registrar.",
  "server hold": "The registry has put the domain on hold, so it does not resolve. Contact your registrar."
};
async function runDomainExpiry(ctx, input) {
  const host = bareHostname(input);
  const domain = registrableDomain(host);
  const tld = domain.split(".").pop() ?? "";
  const platform = platformSuffix(host);
  const bootstrap = await getBootstrap(ctx);
  const base = rdapBaseFor(bootstrap, tld);
  if (!base) {
    throw new ScanError("unsupported_tld", `The .${tld} registry has no RDAP service listed with IANA, so its expiry date cannot be looked up here. Check it in your registrar account.`);
  }
  const rdapUrl = `${base}domain/${encodeURIComponent(domain)}`;
  const { status, json, finalUrl } = await fetchJson(ctx, rdapUrl, "application/rdap+json, application/json;q=0.9");
  if (status === 404)
    throw new ScanError("not_found", `${domain} was not found in the .${tld} registry. It may not be registered.`);
  if (!json)
    throw new ScanError("fetch_failed", `The .${tld} RDAP server answered HTTP ${status}.`);
  const facts = parseRdapDomain(json, ctx.now());
  const findings = [];
  if (platform) {
    findings.push({ id: "platform-subdomain", status: "info", title: `${host} is a subdomain of ${platform}, which the hosting platform registers and renews.`, detail: "Put the site on your own domain before launch if you want control over it.", checklistId: "production-url" });
  }
  if (facts.expires && facts.daysLeft !== undefined) {
    const date = facts.expires.slice(0, 10);
    if (facts.daysLeft < 0) {
      findings.push({ id: "domain-expired", status: "fail", title: `${domain} expired on ${date}.`, detail: "Renew it with your registrar now; expired domains stop resolving and can be lost.", checklistId: CL3 });
    } else if (facts.daysLeft < 7) {
      findings.push({ id: "domain-expires-this-week", status: "fail", title: `${domain} expires in ${facts.daysLeft} day${facts.daysLeft === 1 ? "" : "s"} (${date}).`, detail: "Renew it now and turn on auto-renew with a valid payment method.", checklistId: CL3 });
    } else if (facts.daysLeft < 30) {
      findings.push({ id: "domain-expires-soon", status: "warn", title: `${domain} expires in ${facts.daysLeft} days (${date}).`, detail: "Renew it or confirm auto-renew and the card on file.", checklistId: CL3 });
    } else {
      findings.push({ id: "domain-expiry-ok", status: "pass", title: `${domain} expires on ${date}, ${facts.daysLeft} days from now.`, detail: facts.daysLeft < 90 ? "Confirm auto-renew is on." : undefined, checklistId: CL3 });
    }
  } else {
    findings.push({ id: "domain-expiry-hidden", status: "info", title: `The .${tld} registry does not publish an expiry date for ${domain} over RDAP.`, detail: "Check the renewal date in your registrar account.", checklistId: CL3 });
  }
  for (const [status, detail] of Object.entries(PROBLEM_STATUSES)) {
    if (facts.status.includes(status)) {
      findings.push({ id: `domain-${status.replace(/\s+/g, "-")}`, status: "fail", title: `${domain} has the status "${status}".`, detail, checklistId: CL3 });
    }
  }
  if (facts.status.length && !facts.status.some((s) => s.includes("transfer prohibited"))) {
    findings.push({ id: "domain-no-transfer-lock", status: "info", title: `${domain} has no transfer lock.`, detail: "Turn on the registrar lock (clientTransferProhibited) to make hijacking by transfer harder.", checklistId: CL3 });
  }
  if (facts.dnssec === false) {
    findings.push({ id: "domain-no-dnssec", status: "info", title: `DNSSEC is not enabled for ${domain}.`, detail: "Optional: enable DNSSEC at your DNS provider and registrar to protect against spoofed DNS answers.", checklistId: CL3 });
  }
  return {
    summary: facts.expires ? endSentence(`${domain} expires on ${facts.expires.slice(0, 10)} (${facts.daysLeft} days)${facts.registrar ? `, registrar ${facts.registrar}` : ""}`) : `${domain} is registered${facts.registrar ? ` with ${facts.registrar}` : ""}; the registry does not publish an expiry date.`,
    findings,
    data: {
      domain,
      ...facts.registrar ? { registrar: facts.registrar } : {},
      ...facts.created ? { created: facts.created } : {},
      ...facts.updated ? { updated: facts.updated } : {},
      ...facts.expires ? { expires: facts.expires } : {},
      ...facts.daysLeft !== undefined ? { daysLeft: facts.daysLeft } : {},
      status: facts.status,
      nameservers: facts.nameservers,
      ...facts.dnssec !== undefined ? { dnssec: facts.dnssec } : {},
      rdapSource: finalUrl
    }
  };
}

// src/scan/tools/favicon.ts
var ICON_RELS = ["icon", "apple-touch-icon", "apple-touch-icon-precomposed", "mask-icon"];
var MAX_ICON_PROBES = 4;
function iconFromProbe(entry, probe) {
  if (!probe)
    return entry;
  return { ...entry, status: probe.status, contentType: probe.contentType, width: probe.width, height: probe.height };
}
function probeOk(probe) {
  return Boolean(probe && probe.status !== null && probe.status >= 200 && probe.status < 300);
}
function looksLikeImage(probe) {
  return Boolean(probe && (probe.type || (probe.contentType ?? "").toLowerCase().startsWith("image/")));
}
async function fetchManifest(ctx, url) {
  try {
    const response = await guardedFetch(ctx, url, { headers: { accept: "application/manifest+json,application/json;q=0.9,*/*;q=0.5" }, maxBytes: LIMITS.jsonBytes, maxRedirects: 5 });
    if (response.status < 200 || response.status >= 300)
      return { url, status: response.status, icons: 0, sizes: [] };
    try {
      const json = JSON.parse(decodeText(response.body, response.headers.get("content-type")));
      const icons = Array.isArray(json.icons) ? json.icons : [];
      return { url, status: response.status, icons: icons.length, sizes: icons.map((i) => String(i.sizes ?? "")).filter(Boolean) };
    } catch {
      return { url, status: response.status, icons: 0, sizes: [], error: "The manifest is not valid JSON." };
    }
  } catch (error) {
    return { url, status: null, icons: 0, sizes: [], error: error instanceof Error ? error.message : "Fetch failed." };
  }
}
async function runFavicon(ctx, input) {
  const page = await getPage(ctx, input);
  const findings = [];
  const statusFinding = pageStatusFinding(page, "favicon");
  if (statusFinding && statusFinding.id.endsWith("-redirects"))
    findings.push(statusFinding);
  const icons = [];
  for (const tag of page.parsed.tags) {
    if (tag.name !== "link" || !tag.attrs.href)
      continue;
    const rels = (tag.attrs.rel ?? "").toLowerCase().split(/\s+/);
    const rel = ICON_RELS.find((r) => rels.includes(r));
    if (!rel)
      continue;
    const href = resolveAgainst(page, tag.attrs.href);
    if (!href)
      continue;
    icons.push({ rel: tag.attrs.rel ?? rel, href, ...tag.attrs.sizes ? { sizes: tag.attrs.sizes } : {}, ...tag.attrs.type ? { type: tag.attrs.type } : {} });
  }
  const origin = new URL(page.finalUrl).origin;
  const icoUrl = `${origin}/favicon.ico`;
  const fetchable = icons.filter((i) => !i.href.startsWith("data:"));
  const isBrowserIcon = (i) => /(^|\s)icon(\s|$)/i.test(i.rel);
  const touch = fetchable.filter((i) => !isBrowserIcon(i));
  const ordered = [...fetchable.filter(isBrowserIcon), ...touch.filter((i) => i.sizes === "180x180"), ...touch];
  const toProbe = [...new Set(ordered.map((i) => i.href))].slice(0, MAX_ICON_PROBES);
  const manifestHref = linksWithRel(page.parsed, "manifest")[0]?.attrs.href;
  const manifestUrl = manifestHref ? resolveAgainst(page, manifestHref) : null;
  const [probes, ico, manifest] = await Promise.all([
    Promise.all(toProbe.map((url) => probeImage(ctx, url))),
    probeImage(ctx, icoUrl),
    manifestUrl ? fetchManifest(ctx, manifestUrl) : Promise.resolve(undefined)
  ]);
  const probeByUrl = new Map(probes.map((p) => [p.url, p]));
  const enriched = icons.map((icon) => iconFromProbe(icon, probeByUrl.get(icon.href)));
  const browserIcons = enriched.filter(isBrowserIcon);
  const isEmptyData = (href) => /^data:[^,]*,\s*$/i.test(href);
  const workingBrowserIcons = browserIcons.filter((i) => i.href.startsWith("data:") && !isEmptyData(i.href) || probeOk(probeByUrl.get(i.href)));
  const icoWorks = probeOk(ico) && looksLikeImage(ico);
  if (!browserIcons.length) {
    findings.push(icoWorks ? { id: "favicon-ico-only", status: "pass", title: 'There is no <link rel="icon">, but /favicon.ico exists and browsers fall back to it.', detail: 'Optional: add <link rel="icon" href="/favicon.svg" type="image/svg+xml"> for a sharper icon.' } : { id: "favicon-missing", status: "fail", title: `No favicon: the page declares no <link rel="icon"> and /favicon.ico returns ${ico.status ? `HTTP ${ico.status}` : "no response"}.`, detail: 'Add <link rel="icon" href="/favicon.svg" type="image/svg+xml"> or a /favicon.ico file.' });
  } else if (!workingBrowserIcons.length && browserIcons.every((i) => isEmptyData(i.href))) {
    findings.push({
      id: "favicon-empty",
      status: "warn",
      title: `The only icon link is an empty data: URL (${browserIcons[0].href}), which shows no favicon${icoWorks ? "" : " and stops the browser asking for /favicon.ico"}.`,
      detail: 'Point <link rel="icon"> at a real image, for example /favicon.svg or a 48×48 PNG.'
    });
  } else if (workingBrowserIcons.length) {
    findings.push({ id: "favicon-ok", status: "pass", title: `${plural(workingBrowserIcons.length, "favicon link")} ${workingBrowserIcons.length === 1 ? "works" : "work"}.` });
  }
  for (const icon of enriched) {
    const probe = probeByUrl.get(icon.href);
    if (!probe)
      continue;
    if (!probeOk(probe)) {
      findings.push({ id: "favicon-broken", status: "fail", title: `${icon.rel} ${icon.href} returns ${probe.status ? `HTTP ${probe.status}` : `an error (${probe.error ?? "no response"})`}.`, detail: "Fix the path or remove the link." });
    } else if (!looksLikeImage(probe)) {
      findings.push({ id: "favicon-not-image", status: "warn", title: `${icon.href} is served as ${probe.contentType ?? "an unknown type"}, not as an image.`, detail: "Serve icons with an image/* Content-Type." });
    }
  }
  const raster = enriched.filter((i) => i.width && i.height);
  const hasSvg = enriched.some((i) => (i.type ?? "").includes("svg") || /\.svg(\?|$)/i.test(i.href));
  if (!hasSvg && raster.length && raster.every((i) => (i.width ?? 0) < 48)) {
    findings.push({ id: "favicon-small-for-search", status: "info", title: "Every favicon is smaller than 48×48 pixels.", detail: "Google Search shows favicons from a square icon of at least 48×48; add a larger one or an SVG." });
  }
  const apple = enriched.find((i) => i.rel.toLowerCase().includes("apple-touch-icon"));
  if (!apple) {
    findings.push({ id: "apple-touch-icon-missing", status: "info", title: "No apple-touch-icon is declared.", detail: 'Add <link rel="apple-touch-icon" href="/apple-touch-icon.png"> (180×180 PNG) for iOS home-screen bookmarks.' });
  }
  if (browserIcons.length && !icoWorks) {
    findings.push({ id: "favicon-ico-missing", status: "info", title: `/favicon.ico returns ${ico.status ? `HTTP ${ico.status}` : "no response"}.`, detail: "Some tools and feed readers still request /favicon.ico directly; a copy there avoids 404s in your logs." });
  }
  if (manifest) {
    if (manifest.status === null || manifest.status >= 300 || manifest.error) {
      findings.push({ id: "manifest-broken", status: "warn", title: `The web app manifest ${manifest.url} could not be read: ${manifest.error ?? `HTTP ${manifest.status}`}`, detail: "Fix the manifest link or the file." });
    } else if (!manifest.sizes.some((s) => s.split(/\s+/).includes("192x192")) || !manifest.sizes.some((s) => s.split(/\s+/).includes("512x512"))) {
      findings.push({ id: "manifest-icon-sizes", status: "info", title: `The manifest lists ${plural(manifest.icons, "icon")} but not both 192×192 and 512×512.`, detail: "Chrome uses those two sizes for installed apps and splash screens." });
    } else {
      findings.push({ id: "manifest-ok", status: "pass", title: `The manifest lists ${plural(manifest.icons, "icon")}, including 192×192 and 512×512.` });
    }
  }
  return {
    finalUrl: page.finalUrl,
    summary: workingBrowserIcons.length ? `Found ${plural(icons.length, "icon link")}; ${plural(workingBrowserIcons.length, "favicon")} ${workingBrowserIcons.length === 1 ? "loads" : "load"}.` : icoWorks ? "Only /favicon.ico was found." : "No working favicon was found.",
    findings,
    data: {
      icons: enriched,
      faviconIco: { url: icoUrl, status: ico.status, contentType: ico.contentType },
      ...apple ? { appleTouchIcon: { href: apple.href, status: apple.status ?? null, sizes: apple.sizes } } : {},
      ...manifest ? { manifest } : {}
    }
  };
}

// src/scan/tools/meta-tags.ts
var CL4 = "titles-descriptions";
async function runMetaTags(ctx, input) {
  const page = await getPage(ctx, input);
  const parsed = page.parsed;
  const findings = [];
  const statusFinding = pageStatusFinding(page, "meta");
  if (statusFinding)
    findings.push(statusFinding);
  const title = parsed.title;
  const titleLength = title ? [...title].length : 0;
  const descriptions = metaNamed(parsed, "description");
  const description = descriptions[0] ?? null;
  const descriptionLength = description ? [...description].length : 0;
  const viewport = metaNamed(parsed, "viewport")[0] ?? null;
  const charsetTag = parsed.tags.find((t) => t.name === "meta" && (t.attrs.charset || /charset=/i.test(t.attrs.content ?? "") && (t.attrs["http-equiv"] ?? "").toLowerCase() === "content-type"));
  const charset = charsetTag ? charsetTag.attrs.charset ?? /charset=([\w-]+)/i.exec(charsetTag.attrs.content ?? "")?.[1] ?? null : null;
  const headerCharset = /charset=["']?([\w-]+)/i.exec(page.contentType ?? "")?.[1] ?? null;
  const lang = parsed.htmlAttrs.lang ?? null;
  const robots = metaNamed(parsed, "robots")[0] ?? null;
  const canonical = linksWithRel(parsed, "canonical")[0]?.attrs.href ?? null;
  if (page.isHtml) {
    if (!title) {
      findings.push({ id: "title-missing", status: "fail", title: "The page has no <title>.", detail: "Add a unique, descriptive <title> of about 30–60 characters.", checklistId: CL4 });
    } else if (titleLength > 60) {
      findings.push({ id: "title-long", status: "warn", title: `The title is ${titleLength} characters; Google often truncates titles longer than about 60.`, detail: "Put the most important words first and trim it toward 60 characters.", checklistId: CL4 });
    } else if (titleLength < 10) {
      findings.push({ id: "title-short", status: "warn", title: `The title is only ${titleLength} characters.`, detail: "Describe the page in about 30–60 characters, including the product or page name.", checklistId: CL4 });
    } else {
      findings.push({ id: "title-ok", status: "pass", title: `The title is ${titleLength} characters.`, checklistId: CL4 });
    }
    if (parsed.titleCount > 1) {
      findings.push({ id: "title-multiple", status: "warn", title: `The page has ${parsed.titleCount} <title> tags.`, detail: "Keep exactly one <title> in the <head>.", checklistId: CL4 });
    }
    if (!description) {
      findings.push({ id: "description-missing", status: "warn", title: "There is no meta description, so search engines pick their own snippet.", detail: 'Add <meta name="description" content="…"> summarising the page in about 70–160 characters.', checklistId: CL4 });
    } else if (descriptionLength > 160) {
      findings.push({ id: "description-long", status: "info", title: `The meta description is ${descriptionLength} characters; Google usually shows about the first 150–160.`, detail: "Put the key message in the first 150 characters.", checklistId: CL4 });
    } else if (descriptionLength < 50) {
      findings.push({ id: "description-short", status: "info", title: `The meta description is only ${descriptionLength} characters.`, detail: "Expand it to about 70–160 characters so it can serve as the search snippet.", checklistId: CL4 });
    } else {
      findings.push({ id: "description-ok", status: "pass", title: `The meta description is ${descriptionLength} characters.`, checklistId: CL4 });
    }
    if (descriptions.length > 1) {
      findings.push({ id: "description-multiple", status: "warn", title: `The page has ${descriptions.length} meta description tags.`, detail: "Keep one.", checklistId: CL4 });
    }
    if (!viewport) {
      findings.push({ id: "viewport-missing", status: "warn", title: "There is no viewport meta tag, so phones render the page at desktop width.", detail: 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.' });
    } else if (/user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0+)?(?![\d.])/i.test(viewport)) {
      findings.push({ id: "viewport-zoom-blocked", status: "warn", title: "The viewport tag blocks or limits zooming.", detail: "Remove user-scalable=no and maximum-scale=1 so people can zoom (WCAG 1.4.4)." });
    } else {
      findings.push({ id: "viewport-ok", status: "pass", title: "A viewport meta tag is set." });
    }
    if (!charset && !headerCharset) {
      findings.push({ id: "charset-missing", status: "info", title: "No character encoding is declared in the page or the Content-Type header.", detail: 'Add <meta charset="utf-8"> as the first element in <head>.' });
    }
    if (!lang) {
      findings.push({ id: "lang-missing", status: "warn", title: "The <html> element has no lang attribute.", detail: 'Add lang, e.g. <html lang="en">, so screen readers and translation tools use the right language.' });
    }
    if (parsed.h1Count === 0) {
      findings.push({ id: "h1-missing", status: "info", title: "The page has no <h1> in its HTML.", detail: "Add one visible <h1> that says what the page is about. (Headings added later by JavaScript are not seen here.)" });
    } else if (parsed.h1Count > 1) {
      findings.push({ id: "h1-multiple", status: "info", title: `The page has ${parsed.h1Count} <h1> elements.`, detail: "One main heading is easier to scan; use <h2> for sections." });
    }
  }
  return {
    finalUrl: page.finalUrl,
    summary: page.isHtml ? title ? `Title "${title.length > 70 ? `${title.slice(0, 69)}…` : title}" (${titleLength} chars), ${description ? `description ${descriptionLength} chars` : "no meta description"}.` : "The page has no <title>." : "The URL did not return an HTML page.",
    findings,
    data: { title, titleLength, description, descriptionLength, viewport, charset: charset ?? headerCharset, lang, robots, canonical, h1Count: parsed.h1Count }
  };
}

// src/scan/tools/noindex.ts
var CL5 = "robots-indexing";
function hasNoindex(value) {
  if (!value)
    return false;
  return value.toLowerCase().split(/[\s,]+/).some((d) => d === "noindex" || d === "none");
}
function xRobotsForGoogle(value) {
  if (!value)
    return null;
  const parts = [];
  let currentAgent = null;
  for (const raw of value.split(",")) {
    const piece = raw.trim();
    const prefixed = /^([a-z0-9_-]+)\s*:\s*(.*)$/i.exec(piece);
    if (prefixed && !/^(unavailable_after|max-snippet|max-image-preview|max-video-preview)$/i.test(prefixed[1])) {
      currentAgent = prefixed[1].toLowerCase();
      if (currentAgent === "googlebot")
        parts.push(prefixed[2]);
      continue;
    }
    if (currentAgent === null || currentAgent === "googlebot")
      parts.push(piece);
  }
  return parts.length ? parts.join(", ") : null;
}
async function runNoindex(ctx, input) {
  const page = await getPage(ctx, input);
  const final = new URL(page.finalUrl);
  const findings = [];
  const metaRobots = metaNamed(page.parsed, "robots")[0] ?? null;
  const googlebot = metaNamed(page.parsed, "googlebot")[0] ?? null;
  const xRobotsTag = page.headers.get("x-robots-tag");
  const xRobotsGoogle = xRobotsForGoogle(xRobotsTag);
  let robotsTxtBlocks = null;
  let robotsRule = null;
  try {
    const robots = await getRobots(ctx, final.origin);
    if (robots.found && !robots.isHtml) {
      const verdict = isAllowed(robots.parsed, "googlebot", `${final.pathname}${final.search}`);
      robotsTxtBlocks = !verdict.allowed;
      robotsRule = verdict.rule ? `${verdict.rule.type === "allow" ? "Allow" : "Disallow"}: ${verdict.rule.path}` : null;
    } else if (robots.status >= 500 || robots.status === 429) {
      robotsTxtBlocks = true;
      robotsRule = `robots.txt returns HTTP ${robots.status}`;
    } else {
      robotsTxtBlocks = false;
    }
  } catch {
    robotsTxtBlocks = null;
  }
  const statusOk = page.status >= 200 && page.status < 300 && !page.loop && !page.tooManyRedirects;
  const metaNoindex = hasNoindex(metaRobots) || hasNoindex(googlebot);
  const headerNoindex = hasNoindex(xRobotsGoogle);
  if (!statusOk) {
    findings.push({
      id: "noindex-status",
      status: "fail",
      title: page.loop || page.tooManyRedirects ? "The URL never settles on a page, so it cannot be indexed." : `The page returns HTTP ${page.status}; Google only indexes pages that return 200.`,
      detail: "Fix the response status before looking at robots directives.",
      checklistId: "production-url"
    });
  }
  if (hasNoindex(metaRobots)) {
    findings.push({ id: "meta-noindex", status: "fail", title: `<meta name="robots" content="${metaRobots}"> keeps the page out of search results.`, detail: "Remove noindex (and none) from the robots meta tag if the page should be indexed.", checklistId: CL5 });
  }
  if (hasNoindex(googlebot)) {
    findings.push({ id: "googlebot-noindex", status: "fail", title: `<meta name="googlebot" content="${googlebot}"> keeps the page out of Google.`, detail: "Remove noindex from the googlebot meta tag.", checklistId: CL5 });
  }
  if (headerNoindex) {
    findings.push({ id: "header-noindex", status: "fail", title: `The X-Robots-Tag header (${xRobotsTag}) keeps the page out of search results.`, detail: "Remove noindex from the X-Robots-Tag response header (often set by a staging or preview config).", checklistId: CL5 });
  }
  if (robotsTxtBlocks) {
    findings.push({
      id: "robots-blocks-crawl",
      status: metaNoindex || headerNoindex ? "warn" : "fail",
      title: `robots.txt blocks Googlebot from crawling this URL (${robotsRule ?? "blocked"}).`,
      detail: metaNoindex || headerNoindex ? "Google cannot see a noindex on a page it is not allowed to crawl. To remove the page from search, allow crawling and keep noindex." : "Blocked pages can still be listed without a description if other sites link to them. Allow crawling if the page should rank.",
      checklistId: CL5
    });
  }
  if (/\bnofollow\b/i.test(metaRobots ?? "") || /\bnofollow\b/i.test(xRobotsGoogle ?? "")) {
    findings.push({ id: "nofollow", status: "info", title: "The page asks crawlers not to follow its links (nofollow).", detail: "Remove nofollow unless you mean to stop crawlers following every link on the page.", checklistId: CL5 });
  }
  if (page.hops.length > 1 && statusOk) {
    findings.push({ id: "noindex-redirected", status: "info", title: `${input} redirects to ${page.finalUrl}; the final URL is the one that can be indexed.`, checklistId: "production-url" });
  }
  const indexable = statusOk && !metaNoindex && !headerNoindex && robotsTxtBlocks !== true;
  if (indexable) {
    findings.unshift({ id: "indexable", status: "pass", title: `${page.finalUrl} returns ${page.status} with no noindex directive${robotsTxtBlocks === false ? " and robots.txt allows it" : ""}.`, checklistId: CL5 });
  }
  if (robotsTxtBlocks === null) {
    findings.push({ id: "robots-unknown", status: "info", title: "robots.txt could not be fetched, so crawl access was not checked." });
  }
  return {
    finalUrl: page.finalUrl,
    summary: indexable ? "The page can be indexed." : "The page cannot be indexed as served.",
    findings,
    data: { metaRobots, googlebot, xRobotsTag, robotsTxtBlocks, indexable, statusCode: page.status }
  };
}

// src/scan/tools/redirects.ts
var PERMANENT = new Set([301, 308]);
var TEMPORARY = new Set([302, 303, 307]);
function isRedirectHop(hop) {
  return hop.location !== undefined && (PERMANENT.has(hop.status) || TEMPORARY.has(hop.status));
}
function upgradesToHttps(hops, finalUrl) {
  if (!hops.length)
    return null;
  if (!hops[0].url.startsWith("http:"))
    return null;
  return finalUrl.startsWith("https:");
}
async function probeHttp(ctx, input) {
  const httpUrl = new URL(input);
  httpUrl.protocol = "http:";
  try {
    const response = await guardedFetch(ctx, httpUrl, { maxBytes: 1024, stopBefore: (next) => next.protocol === "https:" });
    const last = response.hops.at(-1);
    const reachedHttps = Boolean(last?.location && new URL(last.location, last.url).protocol === "https:");
    const finalUrl = reachedHttps && last?.location ? new URL(last.location, last.url).toString() : response.url;
    return { url: httpUrl.toString(), hops: response.hops, finalUrl, upgrades: upgradesToHttps(response.hops, finalUrl) };
  } catch (error) {
    return { url: httpUrl.toString(), hops: [], finalUrl: null, upgrades: null, error: error instanceof Error ? error.message : "Request failed." };
  }
}
async function runRedirects(ctx, input) {
  const [page, httpCheck] = await Promise.all([
    getPage(ctx, input),
    input.protocol === "https:" ? probeHttp(ctx, input) : Promise.resolve(null)
  ]);
  const redirectHops = page.hops.filter(isRedirectHop);
  const hopCount = redirectHops.length;
  const findings = [];
  const finalUrl = page.finalUrl;
  const final = new URL(finalUrl);
  if (page.loop) {
    findings.push({
      id: "redirect-loop",
      status: "fail",
      title: `The redirects loop: ${redirectHops.at(-1)?.url ?? input} points back to a URL already in the chain.`,
      detail: "Fix the redirect rules so the chain ends on a page that returns 200. Browsers show ERR_TOO_MANY_REDIRECTS.",
      checklistId: "https-redirects"
    });
  } else if (page.tooManyRedirects) {
    findings.push({
      id: "redirect-too-many",
      status: "fail",
      title: `The chain is longer than ${hopCount} redirects, so it was not followed to the end.`,
      detail: "Redirect straight to the final URL in one hop.",
      checklistId: "https-redirects"
    });
  } else if (page.status >= 200 && page.status < 300) {
    findings.push({ id: "final-ok", status: "pass", title: `The final URL returns HTTP ${page.status}.`, checklistId: "production-url" });
  } else if (page.status >= 300 && page.status < 400) {
    findings.push({ id: "final-redirect-no-location", status: "fail", title: `The final response is HTTP ${page.status} without a usable Location header.`, detail: "Add a Location header or return the page itself.", checklistId: "production-url" });
  } else {
    findings.push({
      id: "final-error",
      status: "fail",
      title: `The final URL returns HTTP ${page.status}.`,
      detail: page.status >= 500 ? "Fix the server error; crawlers and visitors see an error page." : "Point the redirect at a URL that exists, or restore the page.",
      checklistId: "production-url"
    });
  }
  if (!page.loop && !page.tooManyRedirects) {
    if (hopCount === 0) {
      findings.push({ id: "no-redirects", status: "pass", title: "The URL responds directly, with no redirects." });
    } else if (hopCount === 1) {
      findings.push({ id: "single-redirect", status: "pass", title: `One redirect (${redirectHops[0].status}) leads to ${finalUrl}.` });
    } else {
      findings.push({
        id: "redirect-chain",
        status: "warn",
        title: `${plural(hopCount, "redirect")} happen before the final page; each one adds a round trip.`,
        detail: `Redirect ${input} straight to ${finalUrl} in one hop, and link to the final URL directly.`,
        checklistId: "https-redirects"
      });
    }
  }
  const temporary = redirectHops.filter((hop) => TEMPORARY.has(hop.status));
  if (temporary.length) {
    findings.push({
      id: "temporary-redirect",
      status: "info",
      title: `${plural(temporary.length, "hop")} ${temporary.length === 1 ? "uses" : "use"} a temporary redirect (${[...new Set(temporary.map((h) => h.status))].join(", ")}).`,
      detail: "If the move is permanent, use 301 or 308 so search engines treat the target as the main URL."
    });
  }
  const downgrade = redirectHops.find((hop) => hop.url.startsWith("https:") && hop.location && new URL(hop.location, hop.url).protocol === "http:");
  if (downgrade) {
    findings.push({
      id: "https-downgrade",
      status: "fail",
      title: `${downgrade.url} redirects from HTTPS down to HTTP.`,
      detail: "Every redirect target should be an https:// URL.",
      checklistId: "https-redirects"
    });
  }
  if (!page.loop && !page.tooManyRedirects && final.protocol === "http:") {
    findings.push({
      id: "final-http",
      status: "fail",
      title: "The final page is served over plain HTTP.",
      detail: "Serve the site over HTTPS and redirect http:// to https:// with a 301 or 308.",
      checklistId: "https-redirects"
    });
  }
  let httpsUpgrade = input.protocol === "http:" ? upgradesToHttps(page.hops, finalUrl) : null;
  if (httpCheck)
    httpsUpgrade = httpCheck.upgrades;
  const httpStart = httpCheck?.url ?? input.toString();
  if (httpsUpgrade === true) {
    findings.push({ id: "http-upgrades", status: "pass", title: `${httpStart} redirects to HTTPS.`, checklistId: "https-redirects" });
  } else if (httpsUpgrade === false) {
    findings.push({
      id: "http-no-upgrade",
      status: "fail",
      title: `${httpStart} does not redirect to HTTPS.`,
      detail: "Add a 301 or 308 from every http:// URL to its https:// equivalent (on Cloudflare: SSL/TLS, Edge Certificates, Always Use HTTPS).",
      checklistId: "https-redirects"
    });
  } else if (httpCheck?.error) {
    findings.push({ id: "http-unreachable", status: "info", title: `${httpStart} could not be checked: ${httpCheck.error}`, detail: "If port 80 is open, make it answer with a 301 or 308 to the https:// URL.", checklistId: "https-redirects" });
  }
  if (!page.loop && !page.tooManyRedirects && final.hostname !== input.hostname) {
    findings.push({ id: "host-changed", status: "info", title: `The redirects end on a different host: ${final.hostname}.`, detail: "Make sure links, the canonical URL and the sitemap use that host.", checklistId: "production-url" });
  }
  let metaRefresh = null;
  if (page.parsed.metaRefresh !== null) {
    metaRefresh = parseMetaRefresh(page.parsed.metaRefresh);
    findings.push({
      id: "meta-refresh",
      status: "warn",
      title: metaRefresh.url ? `The final page has a meta refresh to ${metaRefresh.url} after ${metaRefresh.seconds} s.` : `The final page has a meta refresh that reloads it after ${metaRefresh.seconds} s.`,
      detail: "Use an HTTP 301 or 308 redirect instead; meta refresh is slower and not every client follows it."
    });
  }
  const summary = page.loop ? "The redirect chain loops." : page.tooManyRedirects ? `The redirect chain is longer than ${hopCount} hops.` : hopCount === 0 ? `${input} answers directly with HTTP ${page.status}.` : `${plural(hopCount, "redirect")} from ${input} to ${finalUrl} (HTTP ${page.status}).`;
  return {
    finalUrl,
    summary,
    findings,
    data: {
      hops: page.hops,
      finalStatus: page.status,
      hopCount,
      loop: page.loop,
      tooManyRedirects: page.tooManyRedirects,
      httpsUpgrade,
      httpCheck: httpCheck ? { url: httpCheck.url, hops: httpCheck.hops, finalUrl: httpCheck.finalUrl } : null,
      metaRefresh
    }
  };
}

// src/scan/tools/robots.ts
var GOOGLE_LIMIT_BYTES = 500 * 1024;
function ruleText(rule) {
  return rule ? `${rule.type === "allow" ? "Allow" : "Disallow"}: ${rule.path}` : "no rule";
}
function blocksEverything(parsed, userAgent) {
  return !isAllowed(parsed, userAgent, "/").allowed && !isAllowed(parsed, userAgent, "/any-page").allowed;
}
async function runRobots(ctx, input) {
  const robots = await getRobots(ctx, input.origin);
  const path = `${input.pathname}${input.search}`;
  const findings = [];
  const parsed = robots.parsed;
  let blocksAll = false;
  let pageAllowed = null;
  let pageAllowedFor = null;
  if (robots.found && !robots.isHtml) {
    findings.push({ id: "robots-found", status: "pass", title: `robots.txt was found (${robots.size} bytes, ${plural(parsed.groups.length, "group")}).`, checklistId: "robots-indexing" });
    blocksAll = blocksEverything(parsed, "*");
    const googlebotBlocked = blocksEverything(parsed, "googlebot");
    if (blocksAll) {
      findings.push({
        id: "robots-blocks-all",
        status: "fail",
        title: "robots.txt blocks every crawler from the whole site.",
        detail: 'Remove "Disallow: /" from the "User-agent: *" group before launch, unless the site must stay out of search.',
        checklistId: "robots-indexing"
      });
    } else if (googlebotBlocked) {
      findings.push({
        id: "robots-blocks-googlebot",
        status: "fail",
        title: "robots.txt blocks Googlebot from the whole site.",
        detail: 'Remove the "Disallow: /" rule from the Googlebot group.',
        checklistId: "robots-indexing"
      });
    }
    const forAll = isAllowed(parsed, "*", path);
    const forGoogle = isAllowed(parsed, "googlebot", path);
    pageAllowedFor = { "*": forAll.allowed, googlebot: forGoogle.allowed };
    pageAllowed = forAll.allowed && forGoogle.allowed;
    if (!blocksAll && !googlebotBlocked) {
      if (pageAllowed) {
        findings.push({ id: "robots-page-allowed", status: "pass", title: `${path} is allowed for all crawlers and Googlebot.`, checklistId: "robots-indexing" });
      } else {
        const blocker = forGoogle.allowed ? forAll : forGoogle;
        findings.push({
          id: "robots-page-blocked",
          status: "fail",
          title: `${path} is blocked for ${forGoogle.allowed ? "crawlers without their own group" : "Googlebot"} by "${ruleText(blocker.rule)}".`,
          detail: "Remove or narrow that rule if this page should appear in search results.",
          checklistId: "robots-indexing"
        });
      }
    }
    if (parsed.sitemaps.length) {
      const relative = parsed.sitemaps.filter((s) => !/^https?:\/\//i.test(s));
      findings.push({ id: "robots-sitemap", status: "pass", title: `robots.txt lists ${plural(parsed.sitemaps.length, "sitemap")}.`, checklistId: "sitemap" });
      if (relative.length) {
        findings.push({ id: "robots-sitemap-relative", status: "warn", title: `${plural(relative.length, "Sitemap line")} ${relative.length === 1 ? "uses" : "use"} a relative URL (${relative[0]}).`, detail: "Sitemap URLs in robots.txt must be absolute, e.g. https://example.com/sitemap.xml.", checklistId: "sitemap" });
      }
    } else {
      findings.push({ id: "robots-no-sitemap", status: "info", title: "robots.txt does not list a sitemap.", detail: `Add a line such as "Sitemap: ${input.origin}/sitemap.xml".`, checklistId: "sitemap" });
    }
    if (robots.size > GOOGLE_LIMIT_BYTES) {
      findings.push({ id: "robots-too-large", status: "warn", title: `robots.txt is ${Math.round(robots.size / 1024)} KiB; Google ignores everything after the first 500 KiB.`, detail: "Consolidate rules with wildcards to shrink the file.", checklistId: "robots-indexing" });
    }
    if (parsed.invalidLines > 0) {
      findings.push({ id: "robots-invalid-lines", status: "info", title: `${plural(parsed.invalidLines, "line")} in robots.txt ${parsed.invalidLines === 1 ? "is" : "are"} not a recognised directive or ${parsed.invalidLines === 1 ? "appears" : "appear"} before any User-agent line.`, detail: 'Crawlers ignore those lines. Check for typos such as "Dissalow".' });
    }
  } else if (robots.found && robots.isHtml) {
    pageAllowed = true;
    findings.push({
      id: "robots-html",
      status: "warn",
      title: "/robots.txt returns an HTML page instead of a plain-text file.",
      detail: "Crawlers find no valid rules in it and crawl everything. Serve a text/plain robots.txt.",
      checklistId: "robots-indexing"
    });
  } else if (robots.status >= 500 || robots.status === 429) {
    pageAllowed = false;
    findings.push({
      id: "robots-server-error",
      status: "fail",
      title: `/robots.txt returns HTTP ${robots.status}. Google treats a server error here as a temporary block on crawling the whole site.`,
      detail: "Make /robots.txt return 200 with your rules, or 404 if you have none.",
      checklistId: "robots-indexing"
    });
  } else if (robots.status >= 400) {
    pageAllowed = true;
    findings.push({
      id: "robots-missing",
      status: "info",
      title: `There is no robots.txt (HTTP ${robots.status}), so crawlers treat the whole site as allowed.`,
      detail: `Add one to list your sitemap: "User-agent: *", "Allow: /", "Sitemap: ${input.origin}/sitemap.xml".`,
      checklistId: "robots-indexing"
    });
  } else {
    findings.push({
      id: "robots-unreadable",
      status: "warn",
      title: `/robots.txt returned HTTP ${robots.status}${robots.status >= 300 && robots.status < 400 ? " and the redirects did not end on a file" : ""}.`,
      detail: "Serve robots.txt directly with HTTP 200, or redirect at most a few times to the file.",
      checklistId: "robots-indexing"
    });
  }
  const summary = !robots.found ? robots.status >= 500 ? `robots.txt returns HTTP ${robots.status}.` : `No robots.txt at ${robots.robotsUrl} (HTTP ${robots.status}).` : blocksAll ? "robots.txt blocks the whole site." : pageAllowed === false ? `robots.txt blocks ${path}.` : `robots.txt allows ${path}.`;
  return {
    finalUrl: robots.finalUrl,
    summary,
    findings,
    data: {
      robotsUrl: robots.robotsUrl,
      status: robots.status,
      found: robots.found && !robots.isHtml,
      size: robots.size,
      groups: parsed.groups,
      sitemaps: parsed.sitemaps,
      blocksAll,
      pageAllowed,
      pageAllowedFor,
      path
    }
  };
}

// src/scan/security.ts
var SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "content-security-policy-report-only",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy"
];
function pickSecurityHeaders(headers) {
  const out = {};
  for (const name of SECURITY_HEADERS)
    out[name] = headers.get(name);
  return out;
}
function parseHsts(value) {
  const first = value.split(",")[0];
  const directives = first.split(";").map((part) => part.trim().toLowerCase());
  const maxAgeDirective = directives.find((d) => d.startsWith("max-age"));
  const maxAgeMatch = maxAgeDirective ? /^max-age\s*=\s*"?(\d+)"?$/.exec(maxAgeDirective) : null;
  return {
    maxAge: maxAgeMatch ? Number(maxAgeMatch[1]) : null,
    includeSubDomains: directives.includes("includesubdomains"),
    preload: directives.includes("preload")
  };
}
function parseCsp(value) {
  const directives = new Map;
  for (const policy of value.split(",")) {
    for (const part of policy.split(";")) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length)
        continue;
      const name = tokens[0].toLowerCase();
      if (!directives.has(name))
        directives.set(name, tokens.slice(1));
    }
  }
  return directives;
}
var ONE_YEAR = 31536000;
function gradeSecurityHeaders(headers, isHttps) {
  if (!isHttps)
    return { grade: "F", score: 0 };
  let score = 0;
  const hsts = headers["strict-transport-security"] ? parseHsts(headers["strict-transport-security"]) : null;
  if (hsts?.maxAge)
    score += hsts.maxAge >= ONE_YEAR ? 25 : 12;
  const csp = headers["content-security-policy"] ? parseCsp(headers["content-security-policy"]) : null;
  if (csp)
    score += scriptAllowsUnsafeInline(csp) ? 15 : 25;
  if ((headers["x-content-type-options"] ?? "").trim().toLowerCase() === "nosniff")
    score += 15;
  if (hasFrameProtection(headers, csp))
    score += 15;
  const referrer = (headers["referrer-policy"] ?? "").toLowerCase();
  if (referrer && !referrer.includes("unsafe-url"))
    score += 10;
  if (headers["permissions-policy"])
    score += 5;
  if (headers["cross-origin-opener-policy"])
    score += 5;
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  return { grade, score };
}
function hasNonceOrHash(sources) {
  return sources.some((s) => /^'(nonce-|sha256-|sha384-|sha512-)/i.test(s));
}
function scriptAllowsUnsafeInline(csp) {
  const sources = csp.get("script-src") ?? csp.get("default-src");
  if (!sources)
    return false;
  const lowered = sources.map((s) => s.toLowerCase());
  return lowered.includes("'unsafe-inline'") && !hasNonceOrHash(sources);
}
function hasFrameProtection(headers, csp) {
  const xfo = (headers["x-frame-options"] ?? "").trim().toLowerCase();
  return xfo === "deny" || xfo === "sameorigin" || Boolean(csp?.has("frame-ancestors"));
}
var CL6 = "security-headers";
function securityFindings(headers, isHttps) {
  const findings = [];
  if (!isHttps) {
    findings.push({
      id: "not-https",
      status: "fail",
      title: "The page is served over plain HTTP.",
      detail: "Serve it over HTTPS and redirect HTTP to HTTPS; browsers ignore HSTS on HTTP responses.",
      checklistId: "https-redirects"
    });
  }
  const hstsRaw = headers["strict-transport-security"];
  if (!hstsRaw) {
    findings.push({
      id: "hsts-missing",
      status: isHttps ? "fail" : "warn",
      title: "Strict-Transport-Security (HSTS) is not set.",
      detail: 'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" once every subdomain serves HTTPS.',
      checklistId: CL6
    });
  } else {
    const hsts = parseHsts(hstsRaw);
    if (hsts.maxAge === null) {
      findings.push({ id: "hsts-invalid", status: "fail", title: "HSTS has no valid max-age, so browsers ignore it.", detail: "Set max-age in seconds, for example max-age=31536000.", checklistId: CL6 });
    } else if (hsts.maxAge === 0) {
      findings.push({ id: "hsts-disabled", status: "fail", title: "HSTS max-age is 0, which tells browsers to forget the policy.", detail: "Set max-age=31536000 (one year) or more.", checklistId: CL6 });
    } else if (hsts.maxAge < ONE_YEAR) {
      findings.push({ id: "hsts-short", status: "warn", title: `HSTS max-age is ${hsts.maxAge} seconds, under one year.`, detail: "Raise max-age to at least 31536000 once HTTPS is stable everywhere.", checklistId: CL6 });
    } else {
      findings.push({ id: "hsts-ok", status: "pass", title: `HSTS is set with max-age=${hsts.maxAge} (at least one year).`, checklistId: CL6 });
    }
    if (hsts.maxAge && !hsts.includeSubDomains) {
      findings.push({ id: "hsts-no-subdomains", status: "info", title: "HSTS does not include subdomains.", detail: "Add includeSubDomains when every subdomain serves HTTPS; it is also required for preload.", checklistId: CL6 });
    }
    if (hsts.maxAge && !hsts.preload) {
      findings.push({ id: "hsts-no-preload", status: "info", title: "HSTS has no preload directive.", detail: "Optional: add preload and submit the domain at hstspreload.org if you want browsers to enforce HTTPS before the first visit.", checklistId: CL6 });
    } else if (hsts.preload && (!hsts.includeSubDomains || (hsts.maxAge ?? 0) < ONE_YEAR)) {
      findings.push({ id: "hsts-preload-ineligible", status: "warn", title: "HSTS asks for preload but the list requires max-age of at least one year and includeSubDomains.", detail: "Add includeSubDomains and max-age=31536000 or remove preload.", checklistId: CL6 });
    }
  }
  const cspRaw = headers["content-security-policy"];
  const csp = cspRaw ? parseCsp(cspRaw) : null;
  if (!csp) {
    const reportOnly = headers["content-security-policy-report-only"];
    findings.push({
      id: "csp-missing",
      status: "warn",
      title: reportOnly ? "Only a report-only Content-Security-Policy is set; it reports violations but blocks nothing." : "Content-Security-Policy is not set.",
      detail: reportOnly ? "Once the reports are clean, send the same policy as Content-Security-Policy." : `Start with a policy such as "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" and widen it for the scripts you load.`,
      checklistId: CL6
    });
  } else {
    findings.push({ id: "csp-present", status: "pass", title: "Content-Security-Policy is set.", checklistId: CL6 });
    if (scriptAllowsUnsafeInline(csp)) {
      findings.push({ id: "csp-unsafe-inline", status: "warn", title: "The CSP allows 'unsafe-inline' scripts without a nonce or hash.", detail: "Replace 'unsafe-inline' in script-src with nonces or hashes for the inline scripts you need.", checklistId: CL6 });
    }
    const scriptSources = (csp.get("script-src") ?? csp.get("default-src") ?? []).map((s) => s.toLowerCase());
    if (scriptSources.includes("'unsafe-eval'")) {
      findings.push({ id: "csp-unsafe-eval", status: "info", title: "The CSP allows 'unsafe-eval' in scripts.", detail: "Remove it unless a library you rely on needs eval().", checklistId: CL6 });
    }
    if (!csp.has("default-src")) {
      findings.push({ id: "csp-no-default-src", status: "warn", title: "The CSP has no default-src, so resource types it does not list are unrestricted.", detail: "Add default-src 'self' as a fallback.", checklistId: CL6 });
    }
    if (!csp.has("object-src") && !(csp.get("default-src") ?? []).some((s) => s.toLowerCase() === "'none'")) {
      findings.push({ id: "csp-no-object-src", status: "info", title: "The CSP does not set object-src 'none'.", detail: "Add object-src 'none' to block plugin content.", checklistId: CL6 });
    }
    if (!csp.has("base-uri")) {
      findings.push({ id: "csp-no-base-uri", status: "info", title: "The CSP does not set base-uri, which does not fall back to default-src.", detail: "Add base-uri 'self' (or 'none') so injected <base> tags cannot redirect relative URLs.", checklistId: CL6 });
    }
    if (!csp.has("frame-ancestors")) {
      findings.push({ id: "csp-no-frame-ancestors", status: "info", title: "The CSP does not set frame-ancestors, which does not fall back to default-src.", detail: "Add frame-ancestors 'self' (or 'none') to control who can embed the page.", checklistId: CL6 });
    }
  }
  const nosniff = (headers["x-content-type-options"] ?? "").trim().toLowerCase();
  findings.push(nosniff === "nosniff" ? { id: "nosniff-ok", status: "pass", title: "X-Content-Type-Options is nosniff.", checklistId: CL6 } : { id: "nosniff-missing", status: "warn", title: "X-Content-Type-Options: nosniff is not set.", detail: 'Add "X-Content-Type-Options: nosniff" so browsers do not guess content types.', checklistId: CL6 });
  findings.push(hasFrameProtection(headers, csp) ? { id: "framing-ok", status: "pass", title: "Framing is restricted by X-Frame-Options or CSP frame-ancestors.", checklistId: CL6 } : { id: "framing-missing", status: "warn", title: "Nothing stops other sites from framing this page (no X-Frame-Options or CSP frame-ancestors).", detail: `Add "X-Frame-Options: SAMEORIGIN" or CSP frame-ancestors 'self' unless the page is meant to be embedded.`, checklistId: CL6 });
  const referrer = (headers["referrer-policy"] ?? "").toLowerCase();
  if (!referrer) {
    findings.push({ id: "referrer-missing", status: "info", title: "Referrer-Policy is not set; browsers default to strict-origin-when-cross-origin.", detail: 'Set it explicitly if you want a stricter policy, e.g. "Referrer-Policy: strict-origin-when-cross-origin".', checklistId: CL6 });
  } else if (referrer.includes("unsafe-url")) {
    findings.push({ id: "referrer-unsafe", status: "warn", title: "Referrer-Policy is unsafe-url, which sends full URLs (including query strings) to every site.", detail: "Use strict-origin-when-cross-origin.", checklistId: CL6 });
  } else {
    findings.push({ id: "referrer-ok", status: "pass", title: `Referrer-Policy is ${headers["referrer-policy"]}.`, checklistId: CL6 });
  }
  findings.push(headers["permissions-policy"] ? { id: "permissions-ok", status: "pass", title: "Permissions-Policy is set.", checklistId: CL6 } : { id: "permissions-missing", status: "info", title: "Permissions-Policy is not set.", detail: 'Optional: disable features you do not use, e.g. "Permissions-Policy: camera=(), microphone=(), geolocation=()".', checklistId: CL6 });
  findings.push(headers["cross-origin-opener-policy"] ? { id: "coop-ok", status: "pass", title: `Cross-Origin-Opener-Policy is ${headers["cross-origin-opener-policy"]}.`, checklistId: CL6 } : { id: "coop-missing", status: "info", title: "Cross-Origin-Opener-Policy is not set.", detail: 'Optional: "Cross-Origin-Opener-Policy: same-origin" isolates the page from windows it opens, if it does not rely on popups such as OAuth.', checklistId: CL6 });
  return findings;
}

// src/scan/tools/security-headers.ts
async function runSecurityHeaders(ctx, input) {
  const page = await getPage(ctx, input);
  const headers = pickSecurityHeaders(page.headers);
  const isHttps = page.finalUrl.startsWith("https:");
  const { grade, score } = gradeSecurityHeaders(headers, isHttps);
  const findings = securityFindings(headers, isHttps);
  const setCount = Object.entries(headers).filter(([name, value]) => value && name !== "content-security-policy-report-only").length;
  return {
    finalUrl: page.finalUrl,
    summary: `Grade ${grade}: ${setCount} of 7 recommended security headers are set on ${page.finalUrl} (HTTP ${page.status}).`,
    findings,
    data: { headers, grade, score, statusCode: page.status }
  };
}

// src/scan/sitemap.ts
function rootElement(xml) {
  let i = 0;
  const text = xml.replace(/^\uFEFF/, "");
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt === -1)
      return null;
    if (text.startsWith("<?", lt)) {
      i = text.indexOf("?>", lt) + 2;
      if (i < 2)
        return null;
      continue;
    }
    if (text.startsWith("<!--", lt)) {
      i = text.indexOf("-->", lt) + 3;
      if (i < 3)
        return null;
      continue;
    }
    if (text.startsWith("<!", lt)) {
      i = text.indexOf(">", lt) + 1;
      if (i < 1)
        return null;
      continue;
    }
    const match = /^<([A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)/.exec(text.slice(lt, lt + 128));
    return match ? { name: match[2], prefix: match[1] ?? "" } : null;
  }
  return null;
}
function unwrapCdata(text) {
  const match = /^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/.exec(text);
  return match ? match[1] : text;
}
function parseSitemap(xml, keep = 50000) {
  const root = rootElement(xml);
  if (root === null)
    return { kind: "invalid", urlCount: 0, locs: [], reason: "The file is not XML." };
  const lowerRoot = root.name.toLowerCase();
  if (lowerRoot === "html")
    return { kind: "invalid", urlCount: 0, locs: [], reason: "The URL returned an HTML page, not a sitemap." };
  if (lowerRoot !== "urlset" && lowerRoot !== "sitemapindex") {
    return { kind: "invalid", urlCount: 0, locs: [], reason: `The root element is <${root.prefix}${root.name}>, not <urlset> or <sitemapindex>.` };
  }
  const kind = lowerRoot === "urlset" ? "urlset" : "sitemapindex";
  const locs = [];
  let urlCount = 0;
  const openTag = `<${root.prefix}loc`.toLowerCase();
  const closeTag = `</${root.prefix}loc`.toLowerCase();
  const lower = xml.toLowerCase();
  let pos = 0;
  while (pos < xml.length) {
    const start = lower.indexOf(openTag, pos);
    if (start === -1)
      break;
    const afterName = start + openTag.length;
    const boundary = lower[afterName];
    if (boundary && !/[\s>/]/.test(boundary)) {
      pos = afterName;
      continue;
    }
    const gt = xml.indexOf(">", afterName);
    if (gt === -1)
      break;
    if (xml[gt - 1] === "/") {
      pos = gt + 1;
      continue;
    }
    let closeStart = lower.indexOf(closeTag, gt + 1);
    let closeGt = -1;
    while (closeStart !== -1) {
      const candidateGt = xml.indexOf(">", closeStart + closeTag.length);
      if (candidateGt === -1) {
        closeStart = -1;
        break;
      }
      if (/^\s*$/.test(xml.slice(closeStart + closeTag.length, candidateGt))) {
        closeGt = candidateGt;
        break;
      }
      closeStart = lower.indexOf(closeTag, closeStart + closeTag.length);
    }
    if (closeStart === -1 || closeGt === -1)
      break;
    urlCount++;
    if (locs.length < keep)
      locs.push(decodeEntities(unwrapCdata(xml.slice(gt + 1, closeStart))).trim());
    pos = closeGt + 1;
  }
  return { kind, urlCount, locs };
}
function isGzip(bytes) {
  return bytes.length >= 2 && bytes[0] === 31 && bytes[1] === 139;
}

// src/scan/tools/sitemap.ts
var MAX_FILES = 3;
var PROTOCOL_URL_LIMIT = 50000;
var SAMPLE = 5;
var stripWww = (host) => host.toLowerCase().replace(/^www\./, "");
async function fetchSitemap(ctx, url, source, siteHost) {
  try {
    const response = await guardedFetch(ctx, url, {
      headers: { accept: "application/xml,text/xml;q=0.9,*/*;q=0.8" },
      maxBytes: LIMITS.sitemapBytes,
      maxRedirects: 5
    });
    if (response.status < 200 || response.status >= 300) {
      return { url, source, status: response.status, kind: "invalid", urlCount: 0, sample: [], locs: [], reason: `HTTP ${response.status}` };
    }
    let bytes = response.body;
    let truncated = response.truncated;
    if (isGzip(bytes)) {
      const unzipped = await gunzipCapped(bytes, LIMITS.sitemapBytes).catch(() => null);
      if (!unzipped)
        return { url, source, status: response.status, kind: "invalid", urlCount: 0, sample: [], locs: [], reason: "The gzip file could not be decompressed." };
      bytes = unzipped.bytes;
      truncated = truncated || unzipped.truncated;
    }
    const parsed = parseSitemap(decodeText(bytes, response.headers.get("content-type")));
    let offHost = 0;
    let httpUrls = 0;
    for (const loc of parsed.locs) {
      try {
        const locUrl = new URL(loc);
        if (stripWww(locUrl.hostname) !== stripWww(siteHost))
          offHost++;
        if (locUrl.protocol === "http:" && url.startsWith("https:"))
          httpUrls++;
      } catch {
        offHost++;
      }
    }
    return {
      url,
      source,
      status: response.status,
      kind: parsed.kind,
      urlCount: parsed.urlCount,
      sample: parsed.locs.slice(0, SAMPLE),
      locs: parsed.locs,
      ...truncated ? { truncated } : {},
      ...parsed.reason ? { reason: parsed.reason } : {},
      offHost,
      httpUrls
    };
  } catch (error) {
    if (error instanceof ScanError && error.code === "blocked_target") {
      return { url, source, status: null, kind: "invalid", urlCount: 0, sample: [], locs: [], error: error.message };
    }
    return { url, source, status: null, kind: "invalid", urlCount: 0, sample: [], locs: [], error: error instanceof Error ? error.message : "Fetch failed." };
  }
}
async function runSitemap(ctx, input) {
  const robots = await getRobots(ctx, input.origin).catch(() => null);
  const fromRobots = ((robots?.found) ? robots.parsed.sitemaps : []).map((s) => {
    try {
      return new URL(s, input.origin).toString();
    } catch {
      return null;
    }
  }).filter((s) => Boolean(s));
  const defaults = ["/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml"].map((p) => new URL(p, input.origin).toString());
  const sitemapUrls = [...new Set([...fromRobots, ...defaults])];
  const siteHost = new URL(robots?.finalUrl ?? input.origin).hostname;
  const checked = [];
  if (fromRobots.length) {
    const first = await Promise.all([...new Set(fromRobots)].slice(0, MAX_FILES).map((url) => fetchSitemap(ctx, url, "robots", siteHost)));
    checked.push(...first);
  } else {
    for (const url of defaults) {
      if (checked.length >= MAX_FILES)
        break;
      const result = await fetchSitemap(ctx, url, "default", siteHost);
      checked.push(result);
      if (result.kind !== "invalid")
        break;
    }
  }
  const index = checked.find((c) => c.kind === "sitemapindex");
  if (index && !checked.some((c) => c.kind === "urlset") && checked.length < MAX_FILES && index.locs[0]) {
    checked.push(await fetchSitemap(ctx, index.locs[0], "index", siteHost));
  }
  const findings = [];
  const valid = checked.filter((c) => c.kind !== "invalid");
  const listedButBroken = checked.filter((c) => c.kind === "invalid" && c.source !== "default");
  if (!valid.length) {
    findings.push({
      id: "sitemap-not-found",
      status: fromRobots.length ? "fail" : "warn",
      title: fromRobots.length ? "The sitemap listed in robots.txt could not be read." : `No sitemap was found at ${defaults.map((d) => new URL(d).pathname).join(", ")} and robots.txt lists none.`,
      detail: fromRobots.length ? "Make the Sitemap URL in robots.txt return 200 with a <urlset> or <sitemapindex> document." : 'Generate an XML sitemap and add "Sitemap: <url>" to robots.txt so crawlers can find it.',
      checklistId: "sitemap"
    });
  } else {
    for (const item of valid) {
      if (item.kind === "sitemapindex") {
        findings.push({ id: "sitemap-index", status: item.urlCount ? "pass" : "warn", title: `${item.url} is a sitemap index with ${plural(item.urlCount, "child sitemap")}.`, ...item.urlCount ? {} : { detail: "An empty index gives crawlers nothing to read. List your sitemaps in it." }, checklistId: "sitemap" });
      } else if (item.urlCount === 0) {
        findings.push({ id: "sitemap-empty", status: "warn", title: `${item.url} is a valid sitemap with no URLs in it.`, detail: "Add <url><loc> entries for the pages you want indexed.", checklistId: "sitemap" });
      } else {
        findings.push({ id: "sitemap-ok", status: "pass", title: `${item.url} lists ${item.truncated ? "at least " : ""}${plural(item.urlCount, "URL")}.`, checklistId: "sitemap" });
      }
      if (item.urlCount > PROTOCOL_URL_LIMIT) {
        findings.push({ id: "sitemap-too-many-urls", status: "fail", title: `${item.url} has ${item.urlCount} entries; the protocol limit is 50,000 per file.`, detail: "Split it into several sitemaps and list them in a sitemap index.", checklistId: "sitemap" });
      }
      if (item.truncated) {
        findings.push({ id: "sitemap-large", status: "info", title: `${item.url} is larger than 5 MB, so only the first 5 MB were read.`, detail: "Sitemaps may be up to 50 MB uncompressed; the count above covers the part that was read.", checklistId: "sitemap" });
      }
      if (item.offHost) {
        findings.push({ id: "sitemap-off-host", status: "warn", title: `${plural(item.offHost, "entry", "entries")} in ${item.url} point at a host other than ${siteHost}.`, detail: "A sitemap should list URLs on its own host; crawlers can ignore the rest.", checklistId: "sitemap" });
      }
      if (item.httpUrls) {
        findings.push({ id: "sitemap-http-urls", status: "warn", title: `${plural(item.httpUrls, "entry", "entries")} in ${item.url} use http:// on an HTTPS site.`, detail: "List the https:// URLs, the ones you want indexed.", checklistId: "sitemap" });
      }
    }
    if (!fromRobots.length) {
      findings.push({ id: "sitemap-not-in-robots", status: "info", title: "robots.txt does not reference the sitemap.", detail: `Add "Sitemap: ${valid[0].url}" to robots.txt.`, checklistId: "sitemap" });
    }
  }
  for (const item of listedButBroken) {
    findings.push({
      id: "sitemap-broken",
      status: "fail",
      title: `${item.url} could not be read: ${item.error ?? item.reason ?? `HTTP ${item.status}`}`,
      detail: item.source === "robots" ? "Fix the URL in robots.txt or make it return a valid sitemap." : "Fix or remove this entry in the sitemap index.",
      checklistId: "sitemap"
    });
  }
  const urlTotal = valid.filter((v) => v.kind === "urlset").reduce((sum, v) => sum + v.urlCount, 0);
  const summary = valid.length ? `Found ${plural(valid.length, "sitemap")}${urlTotal ? ` listing ${urlTotal} URLs` : ""}.` : "No readable sitemap was found.";
  return {
    summary,
    findings,
    data: {
      sitemapUrls,
      checked: checked.map(({ locs: _locs, ...rest }) => rest)
    }
  };
}

// src/scan/tools/twitter-card.ts
var CL7 = "social-preview";
var CARD_TYPES = new Set(["summary", "summary_large_image", "app", "player"]);
async function runTwitterCard(ctx, input) {
  const page = await getPage(ctx, input);
  const findings = [];
  const statusFinding = pageStatusFinding(page, "twitter");
  if (statusFinding)
    findings.push(statusFinding);
  const tags = metaByPrefix(page.parsed, "twitter:");
  const og = metaByPrefix(page.parsed, "og:");
  const pick = (twitterKey, ogKey) => tags[twitterKey] ? { value: tags[twitterKey], source: "twitter" } : og[ogKey] ? { value: og[ogKey], source: "og" } : { value: null, source: null };
  const card = tags["twitter:card"] ?? null;
  const title = pick("twitter:title", "og:title");
  const description = pick("twitter:description", "og:description");
  const imagePick = tags["twitter:image"] ? { value: tags["twitter:image"], source: "twitter" } : tags["twitter:image:src"] ? { value: tags["twitter:image:src"], source: "twitter" } : pick("twitter:image", "og:image");
  let image;
  if (page.isHtml && page.status < 400) {
    if (!card) {
      findings.push({ id: "twitter-card-missing", status: "warn", title: "twitter:card is missing, so X does not know which card layout to use.", detail: 'Add <meta name="twitter:card" content="summary_large_image"> for a large image preview.', checklistId: CL7 });
    } else if (!CARD_TYPES.has(card)) {
      findings.push({ id: "twitter-card-invalid", status: "fail", title: `twitter:card is "${card}", which is not a card type X recognises.`, detail: "Use summary_large_image, summary, app or player.", checklistId: CL7 });
    } else {
      findings.push({ id: "twitter-card-ok", status: "pass", title: `twitter:card is ${card}.`, checklistId: CL7 });
    }
    const fallbacks = [
      ["title", title],
      ["description", description],
      ["image", imagePick]
    ];
    const fromOg = fallbacks.filter(([, v]) => v.source === "og").map(([k]) => k);
    if (fromOg.length) {
      findings.push({ id: "twitter-og-fallback", status: "info", title: `No twitter:${fromOg.join(", twitter:")}; X falls back to the og:${fromOg.join(", og:")} ${fromOg.length === 1 ? "tag" : "tags"}.`, detail: "That is fine. Add twitter:* tags only if you want different text or an image just for X.", checklistId: CL7 });
    }
    if (!title.value) {
      findings.push({ id: "twitter-title-missing", status: "fail", title: "Neither twitter:title nor og:title is set.", detail: 'Add <meta property="og:title" content="…">; X uses it when twitter:title is absent.', checklistId: CL7 });
    }
    if (!description.value) {
      findings.push({ id: "twitter-description-missing", status: "info", title: "Neither twitter:description nor og:description is set.", detail: "Add og:description so the card has a line of text under the title.", checklistId: CL7 });
    }
    if (!imagePick.value) {
      findings.push({ id: "twitter-image-missing", status: card === "summary_large_image" ? "fail" : "warn", title: "Neither twitter:image nor og:image is set, so the card has no image.", detail: "Add og:image (or twitter:image) pointing at a 1200×630 PNG or JPEG.", checklistId: CL7 });
    } else {
      const resolved = resolveAgainst(page, imagePick.value);
      if (resolved) {
        image = await probeImage(ctx, resolved);
        const label = imagePick.source === "og" ? "The card image (from og:image)" : "twitter:image";
        findings.push(...imageBasicsFindings("twitter-image", label, image));
        const dims = dimensionsText(image);
        if (image.width && image.height) {
          const large = card === "summary_large_image" || !card;
          const [minW, minH] = large ? [300, 157] : [144, 144];
          if (image.width < minW || image.height < minH) {
            findings.push({ id: "twitter-image-too-small", status: "fail", title: `${label} is ${dims}; X needs at least ${minW}×${minH} for ${large ? "summary_large_image" : "summary"} cards.`, detail: large ? "Use 1200×630." : "Use a square image of at least 144×144.", checklistId: CL7 });
          } else if (image.width > 4096 || image.height > 4096) {
            findings.push({ id: "twitter-image-too-big", status: "fail", title: `${label} is ${dims}; X accepts at most 4096×4096.`, detail: "Resize it to 1200×630.", checklistId: CL7 });
          } else {
            findings.push({ id: "twitter-image-ok", status: "pass", title: `${label} is ${dims}.`, checklistId: CL7 });
          }
        }
      }
    }
    if (!tags["twitter:site"]) {
      findings.push({ id: "twitter-site-missing", status: "info", title: "twitter:site is not set.", detail: 'Optional: add <meta name="twitter:site" content="@yourhandle"> to attribute the card to your account.', checklistId: CL7 });
    }
  }
  return {
    finalUrl: page.finalUrl,
    summary: !page.isHtml || page.status >= 400 ? "The page could not be read for card tags." : card ? `twitter:card is ${card}${imagePick.value ? "" : " but there is no image"}.` : imagePick.value || title.value ? "Open Graph tags are present but there is no twitter:card tag." : "No Twitter card or Open Graph tags were found.",
    findings,
    data: {
      tags,
      effective: { card, title: title.value, description: description.value, image: imagePick.value ? resolveAgainst(page, imagePick.value) : null },
      effectiveSource: { title: title.source, description: description.source, image: imagePick.source },
      ...image ? { image: { url: image.url, status: image.status, contentType: image.contentType, bytes: image.bytes, width: image.width, height: image.height, type: image.type } } : {}
    }
  };
}

// src/scan/index.ts
var TOOLS = {
  redirects: runRedirects,
  robots: runRobots,
  sitemap: runSitemap,
  "open-graph": runOpenGraph,
  "twitter-card": runTwitterCard,
  favicon: runFavicon,
  "security-headers": runSecurityHeaders,
  "meta-tags": runMetaTags,
  noindex: runNoindex,
  canonical: runCanonical,
  "domain-expiry": runDomainExpiry
};
function prepareInput(raw, ownHosts = [], options = {}) {
  const input = normalizeInput(raw);
  assertFetchableUrl(input, ownHosts, options);
  return input;
}
async function runScan(raw, options = {}) {
  const input = prepareInput(raw, options.ownHosts ?? [], { allowLocal: options.allowLocal });
  const ctx = createContext({
    fetch: options.fetch,
    ownHosts: options.ownHosts,
    now: options.now,
    budgetMs: options.budgetMs,
    extraHeaders: options.headers,
    extraHeadersOrigin: input.origin,
    allowLocal: options.allowLocal
  });
  const skipSet = new Set(options.skip ?? []);
  const requested = options.tools ? [...new Set(options.tools)] : [...TOOL_IDS];
  const selected = requested.filter((tool) => !skipSet.has(tool));
  const page = await getPage(ctx, input);
  const results = await Promise.all(selected.map(async (tool) => {
    try {
      return toResult(tool, input, await TOOLS[tool](ctx, input), new Date(ctx.now()));
    } catch (error) {
      return toError(error, tool);
    }
  }));
  return {
    ok: true,
    input: input.toString(),
    finalUrl: page.finalUrl,
    checkedAt: new Date(ctx.now()).toISOString(),
    results
  };
}

// src/ci/format.ts
var COMMENT_MARKER = "<!-- deploychecklist-launch-gate -->";
var SITE_ORIGIN = "https://deploychecklist.dev";
var SEVERITY_RANK = {
  fail: 0,
  warn: 1,
  info: 2,
  pass: 3
};
function isToolResult(entry) {
  return entry.ok === true;
}
var plural2 = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
function evaluateScan(scan, options = {}) {
  const failOn = options.failOn ?? "fail";
  const ignoreSet = new Set((options.ignore ?? []).map((id) => id.trim().toLowerCase()).filter(Boolean));
  const url = scan.finalUrl ?? scan.input;
  const toolResults = scan.results.filter(isToolResult);
  const toolErrors = scan.results.filter((entry) => entry.ok === false);
  const counts = { fail: 0, warn: 0, pass: 0, info: 0 };
  const failures = [];
  const warnings = [];
  const passes = [];
  const notes = [];
  let ignoredCount = 0;
  for (const result of toolResults) {
    for (const finding of result.findings) {
      if (ignoreSet.has(finding.id.toLowerCase())) {
        ignoredCount += 1;
        continue;
      }
      const item = { ...finding, tool: result.tool };
      counts[item.status] += 1;
      if (item.status === "fail")
        failures.push(item);
      else if (item.status === "warn")
        warnings.push(item);
      else if (item.status === "pass")
        passes.push(item);
      else
        notes.push(item);
    }
  }
  const failedByThreshold = failOn === "fail" ? counts.fail > 0 || toolErrors.length > 0 : failOn === "warn" ? counts.fail > 0 || counts.warn > 0 || toolErrors.length > 0 : false;
  const passed = !failedByThreshold;
  const parts = [];
  if (counts.fail > 0)
    parts.push(plural2(counts.fail, "failure"));
  if (counts.warn > 0)
    parts.push(plural2(counts.warn, "warning"));
  if (toolErrors.length > 0)
    parts.push(plural2(toolErrors.length, "checker error"));
  const verdict = parts.length > 0 ? `${passed ? "Passed with findings" : "Launch gate failed"}: ${parts.join(", ")}` : `Launch gate passed: ${plural2(counts.pass, "check")} passed`;
  return {
    url,
    checkedAt: scan.checkedAt,
    failOn,
    passed,
    exitCode: passed ? 0 : 1,
    verdict,
    counts,
    ignoredCount,
    toolErrors,
    failures,
    warnings,
    passes,
    notes
  };
}
function checklistLink(finding) {
  return finding.checklistId ? `${SITE_ORIGIN}/#check-${encodeURIComponent(finding.checklistId)}` : null;
}
function escapeMarkdownCell(text) {
  return text.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}
function escapeAnnotation(text) {
  return text.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeAnnotationProperty(text) {
  return escapeAnnotation(text).replace(/:/g, "%3A").replace(/,/g, "%2C");
}
function formatTerminal(scan, evaluation) {
  const lines = [];
  const icon = evaluation.passed ? "PASS" : "FAIL";
  lines.push(`[${icon}] Deploy Checklist Launch Gate`);
  lines.push(`Target:   ${evaluation.url}`);
  lines.push(`Summary:  ${evaluation.counts.fail} fail, ${evaluation.counts.warn} warn, ${evaluation.counts.pass} pass, ${evaluation.counts.info} info` + (evaluation.toolErrors.length > 0 ? `, ${evaluation.toolErrors.length} error` : "") + (evaluation.ignoredCount > 0 ? ` (${evaluation.ignoredCount} ignored)` : ""));
  lines.push(`Gate:     fail-on=${evaluation.failOn} -> ${evaluation.verdict}`);
  const actionable = [...evaluation.failures, ...evaluation.warnings].sort((a, b) => SEVERITY_RANK[a.status] - SEVERITY_RANK[b.status]);
  if (actionable.length > 0) {
    lines.push("");
    lines.push("Fix before launch:");
    for (const finding of actionable) {
      const badge = finding.status === "fail" ? "FAIL" : "WARN";
      lines.push(`  [${badge}] (${finding.tool}/${finding.id}) ${finding.title}`);
      if (finding.detail)
        lines.push(`         ${finding.detail}`);
    }
  }
  if (evaluation.toolErrors.length > 0) {
    lines.push("");
    lines.push("Checker errors:");
    for (const err of evaluation.toolErrors) {
      lines.push(`  [ERR ] (${err.tool ?? "scan"}) ${err.error.code}: ${err.error.message}`);
    }
  }
  if (actionable.length === 0 && evaluation.toolErrors.length === 0) {
    lines.push("");
    lines.push(`All ${scan.results.length} checkers finished with no failures or warnings.`);
  }
  lines.push("");
  lines.push(`Full interactive scan: ${SITE_ORIGIN}/scan/?url=${encodeURIComponent(evaluation.url)}`);
  return lines.join(`
`);
}
function formatMarkdown(scan, evaluation, options = {}) {
  const lines = [];
  if (options.includeMarker !== false)
    lines.push(COMMENT_MARKER);
  const headingIcon = evaluation.passed ? "✅" : "❌";
  lines.push(`## ${headingIcon} Deploy Checklist Launch Gate`);
  lines.push("");
  lines.push(`**Target:** \`${evaluation.url}\` · **Gate:** \`fail-on=${evaluation.failOn}\` · **Verdict:** ${evaluation.verdict}`);
  lines.push("");
  lines.push("| Failed | Warnings | Passed | Notes | Checker errors |");
  lines.push("| ---: | ---: | ---: | ---: | ---: |");
  lines.push(`| **${evaluation.counts.fail}** | ${evaluation.counts.warn} | ${evaluation.counts.pass} | ${evaluation.counts.info} | ${evaluation.toolErrors.length} |`);
  const actionable = [...evaluation.failures, ...evaluation.warnings];
  if (actionable.length > 0) {
    lines.push("");
    lines.push("### Fix before launch");
    lines.push("");
    lines.push("| Status | Checker | Finding | Rule ID |");
    lines.push("| --- | --- | --- | --- |");
    for (const finding of actionable) {
      const status = finding.status === "fail" ? "❌ Fail" : "⚠️ Warn";
      const link = checklistLink(finding);
      const text = finding.detail ? `${finding.title} — ${finding.detail}` : finding.title;
      const body = link ? `${escapeMarkdownCell(text)} ([guide](${link}))` : escapeMarkdownCell(text);
      lines.push(`| ${status} | \`${finding.tool}\` | ${body} | \`${finding.id}\` |`);
    }
  } else if (evaluation.toolErrors.length === 0) {
    lines.push("");
    lines.push("No launch blockers or warnings found in the automated URL checks.");
  }
  if (evaluation.toolErrors.length > 0) {
    lines.push("");
    lines.push("### Checker errors");
    lines.push("");
    for (const err of evaluation.toolErrors) {
      lines.push(`- \`${err.tool ?? "scan"}\` (\`${err.error.code}\`): ${err.error.message}`);
    }
  }
  if (evaluation.passes.length > 0 || evaluation.notes.length > 0) {
    lines.push("");
    lines.push(`<details><summary>Passed checks (${evaluation.passes.length}) and notes (${evaluation.notes.length})</summary>`);
    lines.push("");
    for (const item of [...evaluation.passes, ...evaluation.notes]) {
      const icon = item.status === "pass" ? "✓" : "i";
      lines.push(`- \`${icon}\` **${item.tool}** (\`${item.id}\`): ${item.title}`);
    }
    lines.push("");
    lines.push("</details>");
  }
  const scanLink = `${SITE_ORIGIN}/scan/?url=${encodeURIComponent(evaluation.url)}`;
  lines.push("");
  lines.push(`<sub>Scanned ${scan.results.length} checkers at ${evaluation.checkedAt}` + (evaluation.ignoredCount > 0 ? ` · ${evaluation.ignoredCount} ignored` : "") + ` · <a href="${scanLink}">Open interactive report</a> · <a href="${SITE_ORIGIN}/ci/">Deploy Checklist CI</a></sub>`);
  return lines.join(`
`);
}
function formatAnnotations(evaluation) {
  const lines = [];
  for (const finding of evaluation.failures) {
    const title = escapeAnnotationProperty(`Deploy Checklist [${finding.tool}/${finding.id}]`);
    const msg = escapeAnnotation(finding.detail ? `${finding.title} ${finding.detail}` : finding.title);
    lines.push(`::error title=${title}::${msg}`);
  }
  for (const finding of evaluation.warnings) {
    const title = escapeAnnotationProperty(`Deploy Checklist [${finding.tool}/${finding.id}]`);
    const msg = escapeAnnotation(finding.detail ? `${finding.title} ${finding.detail}` : finding.title);
    lines.push(`::warning title=${title}::${msg}`);
  }
  for (const err of evaluation.toolErrors) {
    const title = escapeAnnotationProperty(`Deploy Checklist [${err.tool ?? "scan"}/${err.error.code}]`);
    lines.push(`::error title=${title}::${escapeAnnotation(err.error.message)}`);
  }
  return lines;
}

// src/ci/github.ts
import { appendFileSync, existsSync, readFileSync } from "node:fs";
function appendStepSummary(markdown, env) {
  const file = env.GITHUB_STEP_SUMMARY?.trim();
  if (!file)
    return false;
  appendFileSync(file, `${markdown}

`, "utf8");
  return true;
}
function writeActionOutputs(outputs, env) {
  const file = env.GITHUB_OUTPUT?.trim();
  if (!file)
    return false;
  const blocks = [];
  for (const [key, value] of Object.entries(outputs)) {
    const nonce = crypto.randomUUID().replace(/-/g, "");
    const delimiter = `DEPLOYCHECKLIST_${nonce}`;
    blocks.push(`${key}<<${delimiter}
${value}
${delimiter}
`);
  }
  appendFileSync(file, blocks.join(""), "utf8");
  return true;
}
function readPullRequestNumber(env) {
  const eventPath = env.GITHUB_EVENT_PATH?.trim();
  if (!eventPath || !existsSync(eventPath))
    return null;
  try {
    const payload = JSON.parse(readFileSync(eventPath, "utf8"));
    const candidate = payload.pull_request?.number ?? (payload.issue?.pull_request ? payload.issue.number : undefined) ?? (env.GITHUB_EVENT_NAME?.startsWith("pull_request") ? payload.number : undefined);
    return typeof candidate === "number" && Number.isInteger(candidate) && candidate > 0 ? candidate : null;
  } catch {
    return null;
  }
}
async function upsertPullRequestComment(markdown, env, options = {}) {
  const token = (options.token ?? env.GITHUB_TOKEN ?? "").trim();
  const repo = env.GITHUB_REPOSITORY?.trim();
  const prNumber = readPullRequestNumber(env);
  if (!token)
    return { status: "skipped", reason: "GITHUB_TOKEN is not set." };
  if (!repo || !repo.includes("/"))
    return { status: "skipped", reason: "GITHUB_REPOSITORY is not set." };
  if (!prNumber)
    return { status: "skipped", reason: "Workflow event is not a pull request." };
  const apiBase = (env.GITHUB_API_URL?.trim() || "https://api.github.com").replace(/\/+$/, "");
  const fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
  const headers = {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "deploychecklist-action/1.0",
    "content-type": "application/json"
  };
  try {
    const listUrl = `${apiBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetchImpl(listUrl, { method: "GET", headers });
    if (!listRes.ok) {
      return {
        status: "failed",
        reason: `Listing PR comments failed (HTTP ${listRes.status}). Ensure the job has "pull-requests: write".`
      };
    }
    const comments = await listRes.json();
    const existing = comments.find((comment) => typeof comment.id === "number" && typeof comment.body === "string" && comment.body.includes(COMMENT_MARKER));
    if (existing && typeof existing.id === "number") {
      const patchRes = await fetchImpl(`${apiBase}/repos/${repo}/issues/comments/${existing.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: markdown })
      });
      if (!patchRes.ok) {
        return { status: "failed", reason: `Updating PR comment failed (HTTP ${patchRes.status}).` };
      }
      return { status: "updated", commentId: existing.id };
    }
    const createRes = await fetchImpl(`${apiBase}/repos/${repo}/issues/${prNumber}/comments`, {
      method: "POST",
      headers,
      body: JSON.stringify({ body: markdown })
    });
    if (!createRes.ok) {
      return { status: "failed", reason: `Creating PR comment failed (HTTP ${createRes.status}).` };
    }
    const created = await createRes.json().catch(() => ({}));
    return { status: "created", commentId: created.id };
  } catch (error) {
    return { status: "failed", reason: error instanceof Error ? error.message : "GitHub API request failed." };
  }
}

// src/ci/options.ts
var DEFAULT_CI_TIMEOUT_MS = 30000;
var PREVIEW_DEFAULT_SKIP = ["domain-expiry"];
function isFailOnMode(value) {
  return value === "fail" || value === "warn" || value === "none";
}
function parseHeaderLine(raw) {
  const index = raw.indexOf(":");
  if (index <= 0) {
    throw new Error(`Invalid header "${raw}". Expected "Header-Name: value".`);
  }
  const name = raw.slice(0, index).trim();
  const value = raw.slice(index + 1).trim();
  if (!name || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new Error(`Invalid HTTP header name "${name}".`);
  }
  if (/[\r\n]/.test(value)) {
    throw new Error(`Header "${name}" contains an illegal newline.`);
  }
  return [name, value];
}
function parseHeaderLines(lines) {
  const out = {};
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#"))
      continue;
    const [name, value] = parseHeaderLine(trimmed);
    out[name] = value;
  }
  return out;
}
function parseToolList(raw, flagName) {
  const parts = raw.split(/[,\n]+/).map((part) => part.trim()).filter(Boolean);
  const tools = [];
  for (const part of parts) {
    if (!isToolId(part)) {
      throw new Error(`Unknown tool "${part}" in ${flagName}. Valid tools: ${TOOL_IDS.join(", ")}.`);
    }
    if (!tools.includes(part))
      tools.push(part);
  }
  return tools;
}
function parseIgnoreList(raw) {
  return [
    ...new Set(raw.split(/[,\n]+/).map((part) => part.trim().toLowerCase()).filter(Boolean))
  ];
}
function parseBooleanInput(raw, fallback = false) {
  if (raw === undefined || raw.trim() === "")
    return fallback;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes")
    return true;
  if (normalized === "false" || normalized === "0" || normalized === "no")
    return false;
  throw new Error(`Invalid boolean value "${raw}". Use true or false.`);
}
function resolveToolSelection(options) {
  const skip = new Set(options.skip ?? []);
  const explicitTools = options.tools && options.tools.length > 0 ? options.tools : undefined;
  if (!explicitTools && (options.preview || options.allowLocal)) {
    for (const tool of PREVIEW_DEFAULT_SKIP)
      skip.add(tool);
  }
  return {
    tools: explicitTools,
    skip: [...skip]
  };
}

// src/ci/action.ts
var SITE_ORIGIN2 = "https://deploychecklist.dev";
function input(env, name) {
  const key = `INPUT_${name.toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/-/g, "_").toUpperCase()}`;
  return (env[key] ?? env[altKey] ?? "").trim();
}
async function runAction(env = process.env, deps = {}) {
  const stdout = deps.stdout ?? ((line) => console.log(line));
  const stderr = deps.stderr ?? ((line) => console.error(line));
  const url = input(env, "url");
  if (!url) {
    stderr('::error::Deploy Checklist input "url" is required.');
    return 1;
  }
  try {
    const rawFailOn = input(env, "fail-on") || "fail";
    if (!isFailOnMode(rawFailOn)) {
      throw new Error(`Invalid "fail-on" input "${rawFailOn}". Expected fail, warn, or none.`);
    }
    const preview = parseBooleanInput(input(env, "preview"), false);
    const allowLocal = parseBooleanInput(input(env, "allow-local"), false);
    const commentEnabled = parseBooleanInput(input(env, "comment"), true);
    const rawTools = input(env, "tools");
    const rawSkip = input(env, "skip");
    const rawIgnore = input(env, "ignore");
    const rawHeaders = input(env, "headers");
    const rawTimeout = input(env, "timeout-ms");
    const timeoutMs = rawTimeout ? Number(rawTimeout) : DEFAULT_CI_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000 || timeoutMs > 300000) {
      throw new Error(`Invalid "timeout-ms" input "${rawTimeout}". Expected 1000..300000.`);
    }
    const headers = rawHeaders ? parseHeaderLines(rawHeaders.split(/\r?\n/)) : {};
    const selection = resolveToolSelection({
      tools: rawTools ? parseToolList(rawTools, "tools") : undefined,
      skip: rawSkip ? parseToolList(rawSkip, "skip") : undefined,
      preview,
      allowLocal
    });
    const ignore = rawIgnore ? parseIgnoreList(rawIgnore) : [];
    const scan = await runScan(url, {
      fetch: deps.fetch,
      now: deps.now,
      budgetMs: Math.floor(timeoutMs),
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      allowLocal,
      tools: selection.tools,
      skip: selection.skip
    });
    const evaluation = evaluateScan(scan, { failOn: rawFailOn, ignore });
    const markdown = formatMarkdown(scan, evaluation);
    const reportUrl = `${SITE_ORIGIN2}/scan/?url=${encodeURIComponent(evaluation.url)}`;
    stdout(formatTerminal(scan, evaluation));
    for (const annotation of formatAnnotations(evaluation))
      stdout(annotation);
    appendStepSummary(markdown, env);
    writeActionOutputs({
      status: evaluation.passed ? "pass" : "fail",
      failures: String(evaluation.counts.fail),
      warnings: String(evaluation.counts.warn),
      passed: String(evaluation.counts.pass),
      errors: String(evaluation.toolErrors.length),
      "report-url": reportUrl,
      json: JSON.stringify({ evaluation, scan })
    }, env);
    if (commentEnabled) {
      const token = input(env, "github-token") || env.GITHUB_TOKEN;
      const comment = await upsertPullRequestComment(markdown, env, { token, fetch: deps.fetch });
      if (comment.status === "failed" && comment.reason) {
        stdout(`::warning::Deploy Checklist PR comment skipped: ${comment.reason}`);
      }
    }
    return evaluation.exitCode;
  } catch (error) {
    const message = error instanceof ScanError ? `Scan failed (${error.code}): ${error.message}` : error instanceof Error ? error.message : String(error);
    stderr(`::error::${message}`);
    return 1;
  }
}

// src/ci/action-main.ts
var code = await runAction(process.env);
process.exitCode = code;
