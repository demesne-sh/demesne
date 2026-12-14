import { existsSync, writeFileSync } from "node:fs";

const dir = new URL("../wasm/", import.meta.url);
if (!existsSync(new URL("demesne_wasm.js", dir))) {
  throw new Error("wasm/demesne_wasm.js is missing: scripts/build-wasm.sh did not write it");
}
writeFileSync(new URL("package.json", dir), `${JSON.stringify({ type: "commonjs" }, null, 2)}\n`);
