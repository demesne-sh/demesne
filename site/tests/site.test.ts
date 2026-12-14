import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync, readdirSync, statSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join, relative} from 'node:path';
import {repositoryUrl} from '../src/site.ts';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));

function pages(directory: string): string[] {
  return readdirSync(directory, {withFileTypes: true}).flatMap(entry => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return entry.name === 'playground' || entry.name === 'pagefind' ? [] : pages(path);
    return entry.name.endsWith('.html') ? [path] : [];
  });
}

function target(page: string, path: string): string {
  if (path === '') return page;
  const resolved = join(dist, path);
  return path.endsWith('/') || (existsSync(resolved) && statSync(resolved).isDirectory()) ? join(resolved, 'index.html') : resolved;
}

const built = existsSync(dist) ? pages(dist) : [];
const ids = new Map(built.map(page => [page, new Set([...readFileSync(page, 'utf8').matchAll(/\sid="([^"]+)"/g)].map(match => match[1]))]));

test('the site is built', () => {
  assert.ok(built.some(page => page.endsWith(join('docs', 'index.html'))), 'Run npm run build before npm test.');
});

test('every internal link and anchor in the built site resolves', () => {
  const broken: string[] = [];
  for (const page of built) {
    for (const [, href = ''] of readFileSync(page, 'utf8').matchAll(/href="([^"]+)"/g)) {
      if (/^(https?:|mailto:|data:|\/\/)/.test(href)) continue;
      const [path = '', anchor = ''] = href.split('#');
      const file = target(page, path.split('?')[0] ?? '');
      if (!existsSync(file)) broken.push(`${relative(dist, page)}: ${href}`);
      else if (anchor && file.endsWith('.html') && !ids.get(file)?.has(anchor)) broken.push(`${relative(dist, page)}: ${href} has no #${anchor}`);
    }
  }
  assert.deepEqual(broken, []);
});

test('every playground link opens a snippet the build wrote', () => {
  const linked = new Set(built.flatMap(page => [...readFileSync(page, 'utf8').matchAll(/\/playground\/\?snippet=([a-z0-9-]+)/g)].map(match => match[1])));
  assert.ok(linked.size > 0, 'no playground links in the built docs');
  const missing = [...linked].filter(id => !existsSync(join(dist, 'playground', 'snippets', `${id}.json`)));
  assert.deepEqual(missing, []);
});

test('the Go module path resolves to the go directory of the repository', () => {
  const module = readFileSync(new URL('../../go/go.mod', import.meta.url), 'utf8').match(/^module (\S+)$/m)?.[1] ?? '';
  const [, ...path] = module.split('/');
  const page = join(dist, ...path, 'index.html');
  assert.ok(existsSync(page), `no page at /${path.join('/')}/ for ${module}`);
  const content = readFileSync(page, 'utf8').match(/<meta name="go-import" content="([^"]+)"/)?.[1];
  assert.equal(content, `${module} git ${repositoryUrl} go`);
});
