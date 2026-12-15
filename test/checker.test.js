import assert from "node:assert/strict";
import test from "node:test";
import worker, {matchRules, network, pagesDocument} from "../worker/index.js";

const pagesOrigin = "https://j2sw.github.io";
const prefix = "74.188.242.0/24";
const target = network(prefix);

test("exact and covering prefixes respect length and rule order", () => {
  assert.equal(matchRules("ip prefix-list NN permit 74.188.242.0/23", target, "NN"), null);
  assert.equal(matchRules("ip prefix-list NN permit 74.188.242.0/23 le 24", target, "NN").action, "permit");
  const list = "seq 20 permit 74.188.242.0/23 le 24\nseq 10 deny 74.188.242.0/24";
  assert.equal(matchRules(list, target, "NN").action, "deny");
  const xr = "prefix-set check\n2001:db8::/32 ge 48 le 56\nend-set";
  assert.equal(matchRules(xr, network("2001:db8:1::/48"), "check").action, "permit");
  assert.equal(matchRules(xr, network("2001:db8::/32"), "check"), null);
});

test("GitHub project site uses relative links and loads its client", async () => {
  const document = await pagesDocument();
  assert.match(document, /src="\.\/app\.js"/);
  assert.match(document, /action="\.\/"/);
  assert.match(document, /href="\.\/\?prefix=/);
});

test("Pages endpoint returns cross-origin errors and returns lookup results for the example", async context => {
  const kc = "core2.mci3.he.net";
  const stl = "core2.stl2.he.net";
  const peer = "184.105.92.245";
  const names = ["prefix-filter-as17303", "ipv4-prefix-set-as17303", "ipv4-prefix-set-as17303-deny"];
  const tr = (...cells) => "<tr>" + cells.map(cell => `<td>${cell}</td>`).join("") + "</tr>";
  const list = (router, name) => tr("4", router, name, "verified", "checked", "1", "verified",
    `<a href="/index.php?cmd=display_prefix_list&amp;router=${router}&amp;name=${name}&amp;which=existing">DISPLAY</a>`);
  const session = (ip, router) => tr(ip, router, "ESTAB", "1", "0", '<a href="/index.php">DISPLAY</a>', "good", "updated");
  context.mock.method(globalThis, "fetch", async requestUrl => {
    const url = new URL(requestUrl);
    assert.equal(url.origin, "https://routing.he.net");
    const params = url.searchParams;
    const response = {
      search: () => params.get("pattern") === "AS17303"
        ? `${list(kc, names[0])}${list(stl, names[1])}${list(stl, names[2])}${session(peer, stl)}${session("206.51.7.69", kc)}`
        : tr("17303", prefix, "17303 395029"),
      display_filter: () => params.get("which") === "filter"
        ? "ip prefix-list NN permit 74.188.242.0/23 le 24"
        : `${prefix},accepted,origin 395029 RPKI status VALID.`,
      display_prefix_list: () => ({
        [names[0]]: `ip prefix-list ${names[0]}\nseq 1013 permit 74.188.242.0/23 le 24`,
        [names[1]]: `prefix-set ${names[1]}\n74.188.242.0/23 le 24\nend-set`,
        [names[2]]: `prefix-set ${names[2]}\nend-set`,
      })[params.get("name")],
      display_session: () => `Network Next Hop\n*  ${prefix} ${peer} 0 17303 395029 ?`
    };
    return new Response(`<pre>${response[params.get("cmd")]()}</pre>`);
  });
  const run = (params, origin = pagesOrigin) => worker.fetch(new Request(
    `https://worker.example/api/check?${new URLSearchParams(params)}`, {headers: {Origin: origin}}
  ), {PAGES_ORIGIN: pagesOrigin});
  assert.equal((await run({prefix}, "https://example.org")).status, 403);
  const error = await run({prefix: "bad"});
  assert.equal(error.status, 400);
  assert.equal(error.headers.get("Access-Control-Allow-Origin"), pagesOrigin);
  const search = await run({prefix});
  assert.match((await search.json()).result, /17303 395029/);
  const full = (await (await run({prefix, asn:"17303"})).json()).result;
  assert.equal((full.match(/Permit rule matches/g) ?? []).length, 3);
  const scoped = (await (await run({prefix, asn:"17303", peer})).json()).result;
  assert.match(scoped, /Exact prefix appears in the received-routes snapshot/);
  assert.ok(!scoped.includes(kc));
});


test("upstream failures preserve the HE HTTP status", async context => {
  context.mock.method(globalThis, "fetch", async () => new Response("Unavailable", {status: 503}));
  const request = new Request("https://worker.example/api/check?prefix=74.188.242.0%2F24&asn=17303");
  const response = await worker.fetch(request, {PAGES_ORIGIN: pagesOrigin});
  assert.equal(response.status, 502);
  assert.match((await response.json()).result, /routing.he.net returned HTTP 503/);
});
