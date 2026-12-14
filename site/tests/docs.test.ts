import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile, readdir} from 'node:fs/promises';
import {initSync, run, rewrite_permission} from '../wasm/demesne_wasm.js';
import {compile} from '../src/playground/compile.ts';
import {compose, elides, excerptOf, parseSnippets, snippetMarker, type Snippet} from '../src/docs/snippets.ts';
import type {SourceFile} from '../src/playground/types.ts';

initSync({module: await readFile(new URL('../wasm/demesne_wasm_bg.wasm', import.meta.url))});
const repository = new URL('../../', import.meta.url);
const docs = new URL('docs/', repository);
const contexts = new URL('contexts/', docs);

async function read(path: string, base: URL = repository): Promise<string> {
  return readFile(new URL(path, base), 'utf8');
}

function errors(files: SourceFile[]): string | null {
  const result = compile(run, rewrite_permission, files);
  return result.model ? null : result.error ?? 'no model';
}

function numbered(text: string): string {
  return text.split('\n').map((line, index) => `${String(index + 1).padStart(4)}  ${line}`).join('\n');
}

const pages = (await readdir(docs)).filter(name => name.endsWith('.md') && name !== 'README.md').sort();
const snippets: Snippet[] = [];
for (const page of pages) snippets.push(...parseSnippets(page.slice(0, -'.md'.length), await read(page, docs)));
snippets.push(...parseSnippets('skill', await read('plugins/demesne/skills/demesne/SKILL.md')));
const contextNames = (await readdir(contexts)).filter(name => name.endsWith('.demesne')).map(name => name.slice(0, -'.demesne'.length)).sort();

for (const snippet of snippets) {
  test(`${snippet.page} snippet ${snippet.index + 1} (line ${snippet.line})`, async () => {
    const source = snippet.source;
    switch (source.kind) {
      case 'unannotated':
        assert.fail('Annotate the fence: ```demesne spec, from=<files>, context=<name> or invalid.');
      case 'spec': {
        const failure = errors([{path: `${snippet.page}.demesne`, text: snippet.text}]);
        assert.equal(failure, null, `${failure}\n\n${numbered(snippet.text)}`);
        break;
      }
      case 'excerpt': {
        const files = await Promise.all(source.files.map(async path => ({path, text: await read(path)})));
        assert.ok(files.some(file => excerptOf(file.text, snippet.text)), `The snippet no longer appears in ${source.files.join(', ')}.`);
        const failure = errors(files);
        assert.equal(failure, null, `${source.files.join(', ')} do not compile: ${failure}`);
        break;
      }
      case 'context': {
        assert.ok(!elides(snippet.text), 'A snippet with an elision (…) is an excerpt: put the whole spec in docs/contexts/<name>.demesne and annotate from=docs/contexts/<name>.demesne.');
        const spec = compose(await read(`${source.name}.demesne`, contexts), snippet.text);
        const failure = errors([{path: `${source.name}.demesne`, text: spec}]);
        assert.equal(failure, null, `${failure}\n\n${numbered(spec)}`);
        break;
      }
      case 'invalid': {
        const spec = source.context ? compose(await read(`${source.context}.demesne`, contexts), snippet.text) : snippet.text;
        assert.notEqual(errors([{path: 'snippet.demesne', text: spec}]), null, `The snippet marked invalid compiles:\n\n${numbered(spec)}`);
        break;
      }
    }
  });
}

test('every context is used and holds at most one marker', async () => {
  const used = new Set(snippets.flatMap(snippet => {
    const source = snippet.source;
    if (source.kind === 'context') return [source.name];
    if (source.kind === 'invalid' && source.context) return [source.context];
    if (source.kind === 'excerpt') return source.files.flatMap(path => (path.startsWith('docs/contexts/') && path.endsWith('.demesne') ? [path.slice('docs/contexts/'.length, -'.demesne'.length)] : []));
    return [];
  }));
  assert.deepEqual(contextNames.filter(name => !used.has(name)), [], 'Remove contexts no snippet uses.');
  for (const name of contextNames) {
    const markers = (await read(`${name}.demesne`, contexts)).split('\n').filter(line => line.trim() === snippetMarker).length;
    assert.ok(markers <= 1, `${name} holds ${markers} markers.`);
  }
});
