const origin = "https://routing.he.net";
const cidrPattern = "[0-9a-f:.]+/\\d{1,3}";

class InputError extends Error {}
class SourceError extends Error {}

function safe(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

function decode(html) {
  return html.replace(/&(#x[\da-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (match, entity) => {
    if (entity.startsWith("#")) {
      const value = /^#x/i.test(entity) ? Number.parseInt(entity.slice(2), 16) : Number(entity.slice(1));
      return value <= 0x10ffff ? String.fromCodePoint(value) : match;
    }
    return {amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " "}[entity.toLowerCase()];
  });
}

function address(raw) {
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(raw)) {
    const octets = raw.split(".").map(Number);
    if (octets.some(part => part > 255)) throw new InputError("Enter a valid IP address.");
    return {address: raw, family: 4, bits: 32, number: octets.reduce((n, part) => (n << 8n) + BigInt(part), 0n)};
  }
  if (!/^[\da-f:.]+$/i.test(raw) || !raw.includes(":")) throw new InputError("Enter a valid IP address.");
  try {
    const normalized = new URL(`http://[${raw}]/`).hostname.slice(1, -1);
    const [left, right] = normalized.split("::");
    const head = left ? left.split(":") : [];
    const tail = right ? right.split(":") : [];
    const words = right === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail];
    return {address: normalized, family: 6, bits: 128,
      number: words.reduce((n, word) => (n << 16n) + BigInt(`0x${word}`), 0n)};
  } catch {
    throw new InputError("Enter a valid IPv6 address.");
  }
}

export function network(raw) {
  const parts = raw.split("/");
  if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) {
    throw new InputError("Enter a CIDR prefix such as 74.188.242.0/24.");
  }
  const ip = address(parts[0]);
  const length = Number(parts[1]);
  if (length > ip.bits) throw new InputError("The prefix length exceeds the address size.");
  const hostBits = BigInt(ip.bits - length);
  if ((ip.number >> hostBits) << hostBits !== ip.number) {
    throw new InputError("Use the network address for that prefix length.");
  }
  return {...ip, length, plain: `${ip.address}/${length}`};
}

function exact(raw, target) {
  try {
    return network(raw).plain === target.plain;
  } catch {
    return false;
  }
}

export function matchRules(body, target, name) {
  const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const setHead = new RegExp(`^\\s*prefix-set\\s+${escapedName}\\s*$`, "mi").exec(body);
  let rules;
  if (setHead) {
    const setBody = body.slice(setHead.index + setHead[0].length);
    const end = /^\s*end-set\s*$/mi.exec(setBody);
    if (!end) throw new Error("The prefix-set snapshot is incomplete.");
    const action = name.endsWith("-deny") ? "deny" : "permit";
    rules = setBody.slice(0, end.index).split("\n").map(line => line.trim()).filter(Boolean)
      .map((line, order) => ({action, order, entry: line.replace(/,$/, ""), line}));
  } else {
    rules = [];
    const full = new RegExp(`^\\s*(?:ip|ipv6) prefix-list\\s+${escapedName}(?:\\s+(.*))?\\s*$`, "i");
    for (const [index, raw] of body.split("\n").entries()) {
      const header = full.exec(raw);
      if (header && (!header[1] || header[1].startsWith(":"))) continue;
      const line = (header ? header[1] : raw).trim();
      if (!header && !/^seq\s/i.test(line)) continue;
      const rule = /^(?:seq\s+(\d+)\s+)?(permit|deny)\s+(.+)$/i.exec(line);
      if (!rule) throw new Error("The snapshot contains an unrecognized prefix-list rule.");
      rules.push({action: rule[2].toLowerCase(), order: Number(rule[1] ?? index), entry: rule[3], line});
    }
    if (!rules.length) throw new Error("HE returned no readable prefix-list rules.");
  }

  let first;
  const entryPattern = new RegExp(`^(${cidrPattern})((?:\\s+(?:ge|le|eq)\\s+\\d{1,3}){0,2})$`, "i");
  for (const rule of rules.sort((a, b) => a.order - b.order)) {
    const parsed = entryPattern.exec(rule.entry.trim());
    if (!parsed) throw new Error("The snapshot contains an unrecognized prefix length rule.");
    const base = network(parsed[1]);
    const limits = Object.fromEntries([...parsed[2].toLowerCase().matchAll(/(ge|le|eq)\s+(\d+)/g)]
      .map(([, key, value]) => [key, Number(value)]));
    const low = limits.eq ?? limits.ge ?? base.length;
    const high = limits.eq ?? limits.le ?? (limits.ge === undefined ? base.length : base.bits);
    if (base.length > low || low > high || high > base.bits) throw new Error("The snapshot contains an invalid length range.");
    const shift = BigInt(base.bits - base.length);
    if (!first && base.family === target.family && target.length >= low && target.length <= high &&
        (base.number >> shift) === (target.number >> shift)) first = rule;
  }
  return first ?? null;
}

function source(cmd, params) {
  return new URL(`${cmd === "search" ? "/" : "/index.php"}?${new URLSearchParams({cmd, ...params})}`, origin);
}

function plain(html) {
  return decode(html.replace(/<br\s*\/?\s*>/gi, "\n").replace(/<[^>]*>/g, "")).trim();
}

function rows(html) {
  return Array.from(html.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi), row =>
    Array.from(row[1].matchAll(/<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/gi), cell => ({
      text: plain(cell[1]),
      href: decode(/<a\b[^>]*\bhref=(?:"([^"]*)"|'([^']*)')/i.exec(cell[1])?.slice(1).find(Boolean) ?? "")
    }))
  );
}

async function getPage(url, redirected = false) {
  if (url.origin !== origin || !["/", "/index.php"].includes(url.pathname)) throw new Error("Unexpected HE link.");
  let response;
  try {
    response = await fetch(url.href, {
      redirect: "manual",
      headers: {Accept: "text/html, text/plain", "User-Agent": "J2SW-HE-Prefix-Checker/1.0"},
      signal: AbortSignal.timeout(15000)
    });
  } catch (error) {
    console.error("HE request failed", error.name, error.message);
    throw new SourceError(error.name === "TimeoutError" ? "routing.he.net timed out." : "The checker could not connect to routing.he.net.");
  }
  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.get("Location");
    const next = location && new URL(location, url);
    if (next && next.origin === origin && ["/", "/index.php"].includes(next.pathname) &&
        next.href !== url.href && !redirected) {
      await response.body?.cancel();
      return getPage(next, true);
    }
  }
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new SourceError(`routing.he.net returned HTTP ${response.status}.`);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let html = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > 12 * 1024 * 1024) throw new Error("The HE snapshot is too large to read.");
      html += decoder.decode(chunk.value, {stream: true});
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  }
  html += decoder.decode();
  return {
    html, url,
    text: [...html.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi)].map(match => plain(match[1])).join("\n"),
    modified: /Last Modified\s+([A-Za-z]+\s+\d+\s+\d{4}\s+\d\d:\d\d:\d\d)/.exec(plain(html))?.[1]
  };
}

function href(url, label) {
  return `<a href="${safe(url)}">${safe(label)}</a>`;
}
function change(target, asn, peer = "") {
  return `/?${new URLSearchParams({prefix: target.plain, asn, peer})}`;
}
function detail(label, page) {
  return href(page.url, label) + (page.modified ? ` <small>· HE snapshot ${safe(page.modified)}</small>` : "");
}
function table(head, body) {
  return `<div class="scroll"><table><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${body.map(row =>
    `<tr>${row.map(cell => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function section(title, body) {
  return `<section><h2>${title}</h2>${body}</section>`;
}
async function loadSnapshot(url, evaluate) {
  try {
    const page = await getPage(url);
    return {page, data: evaluate(page)};
  } catch {
    return {page: {url}, unavailable: true};
  }
}

function prefixCandidates(page, target) {
  const candidates = new Map();
  for (const [asn, prefix, path] of rows(page.html)) {
    if (!/^\d+$/.test(asn?.text ?? "") || !exact(prefix?.text ?? "", target)) continue;
    if (!candidates.has(asn.text)) candidates.set(asn.text, new Set());
    candidates.get(asn.text).add(path?.text ?? "");
  }
  return candidates;
}

function sessionData(page, target) {
  const lists = new Map();
  const sessions = [];
  for (const row of rows(page.html)) {
    const [first, router, name] = row;
    if (!router?.text.endsWith(".he.net")) continue;
    if (first.text === String(target.family) && row[7]?.href) {
      const url = new URL(row[7].href, origin);
      const p = url.searchParams;
      if (url.origin !== origin || p.get("cmd") !== "display_prefix_list" || p.get("which") !== "existing" ||
          p.get("router") !== router.text || p.get("name") !== name?.text) continue;
      if (!lists.has(router.text)) lists.set(router.text, []);
      lists.get(router.text).push({name: name.text, status: row[3].text, checked: row[4].text, url});
      continue;
    }
    try {
      const peer = address(first.text);
      if (peer.family === target.family && name) sessions.push({peer: peer.address, router: router.text,
        state: name.text, timestamp: row[7]?.text ?? "", received: Boolean(row[5]?.href)});
    } catch {
      // Other rows do not begin with a neighbor address.
    }
  }
  return {lists, sessions};
}

function verdict(match) {
  return match ? (match.action === "permit" ? "Permit rule matches" : "Deny rule matches") : "No matching rule";
}

async function routerRow(target, router, lists, generated) {
  const checked = [];
  for (const list of lists) {
    const result = await loadSnapshot(list.url, data => matchRules(data.text, target, list.name));
    checked.push({...list, ...result});
  }
  const names = new Set(checked.filter(list => !list.unavailable).map(list => list.name));
  const actions = new Set(checked.flatMap(list => list.data ? [list.data.action] : []));
  const incomplete = checked.some(list => list.unavailable || list.status.toLowerCase() !== "verified") ||
    ![...names].some(name => !name.endsWith("-deny")) ||
    [...names].some(name => name.includes("-prefix-set-") && !name.endsWith("-deny") && !names.has(name + "-deny"));
  let label;
  if (incomplete) label = "Snapshot incomplete";
  else if (actions.size === 2) label = "Permit and deny both match";
  else label = verdict(actions.size ? {action: [...actions][0]} : null);
  if (!incomplete && generated?.action === "permit" && label !== "Permit rule matches") label += " · differs from generated permit";
  return [
    `<strong>${safe(router)}</strong>`,
    safe(label),
    checked.map(list => `${detail(list.name, list.page)}<br><small>${safe(list.status || "Unknown status")}${list.checked ? ` · checked ${safe(list.checked)}` : ""}</small><br>${
      list.unavailable ? "Snapshot unavailable" : list.data ? `<code>${safe(list.data.line)}</code>` : "No matching entry"
    }`).join("<br><br>")
  ];
}

async function lookup(target, asn, peer) {
  if (!asn) {
    const page = await getPage(source("search", {pattern: target.plain}));
    const candidates = prefixCandidates(page, target);
    const results = [...candidates].map(([candidate, paths]) => [href(change(target, candidate), `AS${candidate}`),
      [...paths].map(path => `<code>${safe(path)}</code>`).join("<br>")]);
    return section("Published route search", (results.length
      ? `<p>Choose the ASN that sends the prefix to HE.</p>${table(["Neighbor ASN", "Published AS path"], results)}`
      : "<p>No exact route rows found. Enter the ASN that sends the prefix to HE to check its filter.</p>") +
      `<p>${href(page.url, "HE prefix search")}</p>`);
  }

  const page = await getPage(source("search", {pattern: `AS${asn}`}));
  const {lists, sessions} = sessionData(page, target);
  const selected = peer ? sessions.filter(session => session.peer === peer) : sessions;
  if (peer && !selected.length) throw new InputError(`HE has no published IPv${target.family} session at ${peer} for AS${asn}.`);
  const params = {as: asn, af: String(target.family)};
  const [generated, reasons] = await Promise.all([
    loadSnapshot(source("display_filter", {...params, which: "filter"}), data => matchRules(data.text, target, "NN")),
    loadSnapshot(source("display_filter", {...params, which: "reasons"}), data => {
      if (!data.text) throw new Error("No readable reasons snapshot.");
      return data.text.split("\n").flatMap(line => {
        const match = /^([^,]+),([^,]+),(.+)$/.exec(line.trim());
        return match && exact(match[1], target) ? [[match[2], match[3]]] : [];
      });
    })
  ]);
  const matched = generated.data;
  const reasonText = reasons.unavailable ? "<p>Reasons snapshot unavailable.</p>" : reasons.data.length
    ? `<ul>${reasons.data.map(([status, reason]) => `<li><strong>${safe(status)}</strong> · ${safe(reason)}</li>`).join("")}</ul>`
    : "<p>HE shows no reason for this exact prefix.</p>";
  const generatedHtml = section("Generated filter", `<p><strong>${generated.unavailable ? "Filter unavailable" : verdict(matched)}</strong>
      ${matched ? `<code>${safe(matched.line)}</code>` : ""}</p><p>${detail("HE generated filter", generated.page)}</p>
      ${reasonText}<p>${detail("HE route reasons", reasons.page)}</p>`);

  const scope = [...lists].filter(([router]) => !peer || selected.some(session => session.router === router));
  const routerRows = [];
  const tooManyLists = scope.reduce((count, [, filters]) => count + filters.length, 0) > 40;
  if (!tooManyLists) {
    for (let index = 0; index < scope.length; index += 4) {
      const batch = scope.slice(index, index + 4);
      routerRows.push(...await Promise.all(batch.map(([router, filters]) => routerRow(target, router, filters, matched))));
    }
  }
  const emptyRouterText = tooManyLists
    ? "<p>This lookup has too many published lists for one request. Select a connection to narrow the check.</p>"
    : "<p>HE shows no router filter snapshot for this scope.</p>";
  const routerHtml = section("Router filters",
    (routerRows.length ? table(["HE router", "Prefix match", "Published rule and snapshot"], routerRows)
      : emptyRouterText) +
    "<p>These are HE’s published snapshots. Live BGP acceptance depends on the route and the session policy.</p>");

  const sessionRows = selected.map(item => [href(change(target, asn, item.peer), item.peer), safe(item.router),
    safe(item.state), safe(item.timestamp || "Unknown")]);
  let sessionHtml = sessionRows.length ? table(["Neighbor IP", "HE router", "Session status", "Received data updated"], sessionRows)
    : "<p>HE shows no published sessions for this address family.</p>";
  if (peer) {
    if (selected.some(session => session.received)) {
      const routes = await loadSnapshot(source("display_session", {as: asn, ip: peer, which: "received"}), data => {
        if (!/\b(?:Network|Prefix)\s+Next Hop\b|\bThere are 0 received routes\b/i.test(data.text)) {
          throw new Error("Unrecognized received-routes snapshot.");
        }
        const entry = new RegExp(`^\\s*(?:[*>a-z?]+\\s+)?(${cidrPattern})(?:\\s|$)`, "i");
        return data.text.split("\n").filter(line => exact(entry.exec(line)?.[1] ?? "", target)).map(line => line.trim());
      });
      sessionHtml += `<p>${routes.unavailable ? "Received-routes snapshot unavailable." : routes.data.length
        ? "Exact prefix appears in the received-routes snapshot." : "Exact prefix absent from the received-routes snapshot."}</p>`;
      if (routes.data?.length) sessionHtml += `<ul>${routes.data.map(line => `<li><code>${safe(line)}</code></li>`).join("")}</ul>`;
      sessionHtml += `<p>${detail("HE received routes", routes.page)}</p>`;
    } else sessionHtml += "<p>HE provides no received-routes link for this session.</p>";
    sessionHtml += `<p>${href(change(target, asn), "Show all connections")}</p>`;
  } else if (selected.length) sessionHtml += "<p>Choose a neighbor IP to check its received-routes snapshot.</p>";
  return `<p class="scope"><code>${safe(target.plain)}</code> · AS${safe(asn)} · ${href(page.url, "HE ASN record")}</p>` +
    generatedHtml + routerHtml + section("Connections", sessionHtml);
}

const style = '\n:root{color-scheme:dark;--base:#101820;--panel:#18232d;--line:#334552;--text:#eef3f6;--soft:#b9c9d4;--accent:#8ce1da}\n*{box-sizing:border-box}body{margin:0;background:var(--base);color:var(--text);font:16px/1.5 system-ui,sans-serif}\nmain{max-width:1120px;margin:auto;padding:56px 24px}h1{font-size:clamp(2rem,5vw,3.25rem);line-height:1.08;margin:0 0 12px;letter-spacing:-.04em}\nh2{font-size:1.2rem;margin:0 0 10px}p{margin:0 0 12px;color:var(--soft)}section,form{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-top:18px}\nform{display:grid;grid-template-columns:1.2fr 1fr 1.25fr auto;gap:14px;align-items:end}label{display:grid;gap:7px;font-weight:650}label small{font-weight:400;color:var(--soft)}\ninput,button{height:46px;border-radius:8px;font:inherit}input{min-width:0;width:100%;color:var(--text);background:var(--base);border:1px solid var(--line);padding:0 11px}\nbutton{background:var(--accent);color:#092423;border:0;padding:0 17px;font-weight:700;cursor:pointer}a{color:var(--accent);text-underline-offset:.2em}a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:3px}\ncode{font: .93em ui-monospace,monospace;color:var(--text);overflow-wrap:anywhere}small{font-size:.82rem;color:var(--soft)}strong{color:var(--text)}\n.scroll{overflow:auto;margin:8px 0 14px}table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:10px 12px;vertical-align:top;border-bottom:1px solid var(--line)}th{white-space:nowrap;font-size:.83rem;color:var(--soft)}\n.scope{margin:22px 0 0}.error{border-color:#bf826d}.error p{margin:0;color:#ffbca4}section p:last-child{margin-bottom:0}\n@media(max-width:760px){main{padding:32px 14px}form{grid-template-columns:1fr 1fr}section,form{padding:14px}}@media(max-width:465px){form{grid-template-columns:1fr}}\n';

function layout(values, result, status, pages = false) {
  const {prefix, asn, peer} = values;
  const example = "/?prefix=74.188.242.0%2F24&asn=17303";
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Check Hurricane Electric’s published BGP filters by prefix, ASN, and connection.">
<title>J2SW HE BGP Prefix Checker</title><style>${style}</style>${pages ? '<script type="module" src="./app.js"></script>' : ''}</head><body><main>
<h1>HE BGP Prefix Checker</h1>
<p>Check Hurricane Electric’s published BGP filters by prefix, ASN, and connection.</p>
<form action="${pages ? './' : '/'}" method="get">
<label>Prefix<input name="prefix" value="${safe(prefix)}" placeholder="74.188.242.0/24" required maxlength="49" spellcheck="false"></label>
<label>HE-facing ASN<input name="asn" value="${safe(asn)}" placeholder="AS17303 · optional" maxlength="12" spellcheck="false"></label>
<label>Neighbor IP<input name="peer" value="${safe(peer)}" placeholder="Optional · exact connection" maxlength="45" spellcheck="false"></label>
<button>Check prefix</button>
</form><p class="scope">${href((pages ? "." : "") + example, "Check 74.188.242.0/24 with AS17303")}</p>
<div id="lookup-result" aria-live="polite">${result}</div></main></body></html>`, {status, headers: {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'"
  }});
}

export function pagesDocument() {
  return layout({prefix: "", asn: "", peer: ""}, "", 200, true).text();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const api = url.pathname === "/api/check";
    if (url.pathname !== "/" && !api) return new Response("Not found", {status: 404});
    const caller = request.headers.get("Origin");
    const allowed = env?.PAGES_ORIGIN;
    if (api && caller && caller !== allowed) return new Response("Origin not allowed", {status: 403});
    const cors = api ? {Vary: "Origin", ...(allowed ? {"Access-Control-Allow-Origin": allowed} : {})} : {};
    if (request.method !== "GET") return new Response("Use GET", {status: 405, headers: {Allow: "GET"}});
    if (url.search.length > 1024) return new Response("Query too long", {status: 414});
    const input = Object.fromEntries(["prefix", "asn", "peer"].map(key => [key, (url.searchParams.get(key) ?? "").trim()]));
    if (!api && !Object.keys(input).some(key => url.searchParams.has(key))) return layout(input, "", 200);
    let result, status = 200;
    try {
      const target = network(input.prefix);
      let asn = "";
      if (input.asn) {
        const parsed = /^(?:AS)?(\d{1,10})$/i.exec(input.asn);
        if (!parsed || !Number(parsed[1]) || Number(parsed[1]) >= 4294967295) {
          throw new InputError("Enter a valid HE-facing ASN, such as AS17303.");
        }
        asn = String(Number(parsed[1]));
      }
      let peer = "";
      if (input.peer) {
        if (!asn) throw new InputError("Enter an HE-facing ASN to check a specific connection.");
        const ip = address(input.peer);
        if (ip.family !== target.family) throw new InputError("Use a neighbor IP in the same address family as the prefix.");
        peer = ip.address;
      }
      result = await lookup(target, asn, peer);
    } catch (error) {
      const message = error instanceof InputError || error instanceof SourceError
        ? error.message : "Could not read the routing.he.net response. Try the lookup again.";
      if (!(error instanceof InputError || error instanceof SourceError)) console.error("HE lookup failed", error.name, error.message);
      status = error instanceof InputError ? 400 : 502;
      result = `<section class="error" role="alert"><p>${safe(message)}</p></section>`;
    }
    if (api) return Response.json({result}, {status, headers: {...cors, "Cache-Control": "no-store"}});
    return layout(input, result, status);
  }
};
