import {workerOrigin} from "./config.js";

const form = document.querySelector("form");
const output = document.querySelector("#lookup-result");
const fields = ["prefix", "asn", "peer"];
const allowedTags = new Set([
  "P", "CODE", "A", "SECTION", "H2", "STRONG", "UL", "LI", "SMALL", "BR",
  "DIV", "TABLE", "THEAD", "TBODY", "TR", "TH", "TD"
]);
const allowedClasses = new Set(["scope", "scroll", "error"]);
let activeLookup;

function status(text) {
  const p = document.createElement("p");
  p.className = "scope";
  p.textContent = text;
  output.replaceChildren(p);
}

function copyResult(node) {
  if (node.nodeType === Node.TEXT_NODE) return document.createTextNode(node.textContent);
  if (!allowedTags.has(node.tagName)) return document.createDocumentFragment();
  const copy = document.createElement(node.tagName);
  for (const name of node.classList) {
    if (allowedClasses.has(name)) copy.classList.add(name);
  }
  if (node.getAttribute("role") === "alert") copy.setAttribute("role", "alert");
  if (node.tagName === "TH") copy.scope = "col";
  if (node.tagName === "A") {
    const href = node.getAttribute("href") ?? "";
    if (href.startsWith("/?")) {
      copy.href = location.pathname + href.slice(1);
      copy.dataset.lookup = "";
    } else if (href.startsWith("https://routing.he.net/")) {
      copy.href = href;
    }
  }
  copy.append(...Array.from(node.childNodes, copyResult));
  return copy;
}

async function showLookup(params) {
  activeLookup?.abort();
  output.removeAttribute("aria-busy");
  for (const field of fields) form.elements[field].value = params.get(field) ?? "";
  if (!workerOrigin) {
    status("The HE lookup endpoint is awaiting deployment.");
    return;
  }
  if (!params.has("prefix")) {
    output.replaceChildren();
    return;
  }
  const controller = new AbortController();
  activeLookup = controller;
  status("Checking the published HE snapshots…");
  output.setAttribute("aria-busy", "true");
  try {
    const url = new URL("/api/check", workerOrigin);
    for (const field of fields) {
      if (params.has(field)) url.searchParams.set(field, params.get(field));
    }
    const response = await fetch(url, {credentials: "omit", signal: controller.signal});
    const {result} = await response.json();
    if (typeof result !== "string") throw new Error("Unexpected response.");
    const parsed = new DOMParser().parseFromString(result, "text/html");
    if (!controller.signal.aborted) output.replaceChildren(...Array.from(parsed.body.childNodes, copyResult));
  } catch {
    if (!controller.signal.aborted) status("The HE lookup endpoint could not be reached. Try the check again.");
  } finally {
    if (activeLookup === controller) output.removeAttribute("aria-busy");
  }
}

function navigate(params) {
  history.pushState(null, "", `?${params}`);
  showLookup(params);
}

form.addEventListener("submit", event => {
  event.preventDefault();
  navigate(new URLSearchParams(new FormData(form)));
});
output.addEventListener("click", event => {
  const link = event.target.closest("a[data-lookup]");
  if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  navigate(new URL(link.href).searchParams);
});
window.addEventListener("popstate", () => showLookup(new URLSearchParams(location.search)));
showLookup(new URLSearchParams(location.search));
