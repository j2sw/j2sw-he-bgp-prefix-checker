import {copyFile, mkdir, writeFile} from "node:fs/promises";
import {pagesDocument} from "../worker/index.js";

const input = process.env.HE_WORKER_URL?.trim();
let workerOrigin = "";
if (input) {
  const url = new URL(input);
  if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("HE_WORKER_URL must be an HTTPS origin, such as https://he-checker.example.workers.dev.");
  }
  workerOrigin = url.origin;
}
const output = new URL("../dist/", import.meta.url);
await mkdir(output, {recursive: true});
await Promise.all([
  writeFile(new URL("index.html", output), await pagesDocument()),
  writeFile(new URL("config.js", output), `export const workerOrigin = ${JSON.stringify(workerOrigin)};\n`),
  writeFile(new URL(".nojekyll", output), ""),
  copyFile(new URL("../web/app.js", import.meta.url), new URL("app.js", output))
]);
