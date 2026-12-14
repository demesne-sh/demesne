import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = fileURLToPath(new URL("..", import.meta.url));
const from = resolve(process.argv[2] ?? join(pkg, "../../../docs"));
const to = resolve(process.argv[3] ?? join(pkg, "docs"));

function pages(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      return pages(path);
    }
    return entry.isFile() && entry.name.endsWith(".md") ? [path] : [];
  });
}

rmSync(to, { recursive: true, force: true });
mkdirSync(to, { recursive: true });
if (!existsSync(from)) {
  console.warn(`no guide at ${from}: the server will offer no docs resources`);
  process.exit(0);
}
const found = pages(from);
for (const page of found) {
  const target = join(to, relative(from, page));
  mkdirSync(dirname(target), { recursive: true });
  cpSync(page, target);
}
console.log(`copied ${found.length} guide page(s) from ${from}`);
