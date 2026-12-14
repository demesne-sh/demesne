import {cp, mkdir, readFile, readdir, rm, writeFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {basename, resolve} from 'node:path';
import {build} from 'esbuild';
import {compose, parseSnippets, snippetId} from './src/docs/snippets.ts';
import type {Example, SourceFile} from './src/playground/types.ts';

const root = fileURLToPath(new URL('../', import.meta.url));
const site = resolve(root, 'site');
const docs = resolve(root, 'docs');
const shared = resolve(root, 'crates/cli/src/visualise/assets');
const playground = resolve(site, 'public/playground');
const bin = (name: string) => resolve(site, 'node_modules/.bin', name);
const playgroundOnly = process.argv.includes('playground');

function step(command: string, args: string[], cwd: string): void {
  const result = spawnSync(command, args, {cwd, stdio: 'inherit'});
  if (result.status !== 0) process.exit(result.status ?? 1);
}

async function copyExamples(directory: string, prefix: string, examples: Example[]): Promise<void> {
  const entries = (await readdir(directory, {withFileTypes: true})).sort((a, b) => a.name.localeCompare(b.name, 'en'));
  for (const entry of entries) {
    const name = prefix + entry.name;
    if (entry.isDirectory()) {
      await copyExamples(resolve(directory, entry.name), `${name}/`, examples);
      continue;
    }
    if (!entry.name.endsWith('.demesne')) continue;
    const path = `examples/${name}`;
    await mkdir(resolve(playground, path, '..'), {recursive: true});
    await cp(resolve(directory, entry.name), resolve(playground, path));
    const id = name.slice(0, -'.demesne'.length);
    examples.push({id, title: id, path: `./${path}`});
  }
}

async function writeSnippets(): Promise<number> {
  const directory = resolve(playground, 'snippets');
  await mkdir(directory, {recursive: true});
  let count = 0;
  for (const name of (await readdir(docs)).filter(file => file.endsWith('.md') && file !== 'README.md').sort()) {
    const page = name.slice(0, -'.md'.length);
    for (const snippet of parseSnippets(page, await readFile(resolve(docs, name), 'utf8'))) {
      const source = snippet.source;
      let files: SourceFile[];
      if (source.kind === 'spec') files = [{path: `${page}.demesne`, text: snippet.text}];
      else if (source.kind === 'excerpt') files = await Promise.all(source.files.map(async path => ({path: basename(path), text: await readFile(resolve(root, path), 'utf8')})));
      else if (source.kind === 'context') files = [{path: `${page}.demesne`, text: compose(await readFile(resolve(docs, 'contexts', `${source.name}.demesne`), 'utf8'), snippet.text)}];
      else continue;
      await writeFile(resolve(directory, `${snippetId(page, snippet.text)}.json`), `${JSON.stringify(files)}\n`);
      count += 1;
    }
  }
  return count;
}

step('bash', ['scripts/build-wasm.sh', 'site/wasm', 'web'], root);
step(bin('tsc'), ['-p', 'tsconfig.worker.json'], site);
step(bin('tsc'), ['-p', 'tsconfig.node.json'], site);

await rm(playground, {recursive: true, force: true});
await build({
  entryPoints: [resolve(site, 'src/playground/adapter.ts'), resolve(site, 'src/playground/worker.ts')],
  outdir: playground,
  bundle: true,
  format: 'esm',
  target: 'es2022',
  minify: true,
  logLevel: 'warning',
});
for (const name of ['app.js', 'style.css', 'logo.png']) await cp(resolve(shared, name), resolve(playground, name));
const html = (await readFile(resolve(shared, 'index.html'), 'utf8'))
  .replaceAll('href="/logo.png"', 'href="./logo.png"')
  .replaceAll('src="/logo.png"', 'src="./logo.png"')
  .replace('href="/style.css"', 'href="./style.css"')
  .replace('src="/app.js"', 'src="./adapter.js"');
await writeFile(resolve(playground, 'index.html'), html);
await mkdir(resolve(playground, 'wasm'), {recursive: true});
await cp(resolve(site, 'wasm/demesne_wasm_bg.wasm'), resolve(playground, 'wasm/demesne_wasm_bg.wasm'));

const examples: Example[] = [];
await copyExamples(resolve(root, 'examples'), '', examples);
await writeFile(resolve(playground, 'examples.json'), `${JSON.stringify(examples, null, 2)}\n`);
console.log(`playground: ${examples.length} examples, ${await writeSnippets()} snippets`);

if (!playgroundOnly) {
  await rm(resolve(site, 'node_modules/.astro'), {recursive: true, force: true});
  step(bin('astro'), ['check'], site);
  step(bin('astro'), ['build'], site);
}
