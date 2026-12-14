import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {initSync, run, rewrite_permission} from '../wasm/demesne_wasm.js';
import {compile} from '../src/playground/compile.ts';
import type {Example, Inspection, Permission, PermissionEdit, SourceFile} from '../src/playground/types.ts';

initSync({module: await readFile(new URL('../wasm/demesne_wasm_bg.wasm', import.meta.url))});
const source = await readFile(new URL('../../examples/canonical/boolean.demesne', import.meta.url), 'utf8');
const file: SourceFile = {path: 'boolean.demesne', text: source};
const rule = 'viewer and member and not banned';
const edit: PermissionEdit = {path: file.path, object: 'resource', verb: 'view', expected: rule, replacement: 'viewer + member'};

function inspect(files: SourceFile[], change?: PermissionEdit): Inspection {
  return compile(run, rewrite_permission, files, change);
}

function firstPermission(result: Inspection): Permission {
  const permission = result.model?.objects[0]?.permissions[0];
  assert.ok(permission);
  return permission;
}

function firstPolicies(result: Inspection): unknown[] | undefined {
  return result.model?.objects[0]?.policies;
}

test('every offered example compiles with policies and located source', async () => {
  const examples = JSON.parse(await readFile(new URL('../public/playground/examples.json', import.meta.url), 'utf8')) as Example[];
  assert.equal(examples.length, 16);
  for (const example of examples) {
    const text = await readFile(new URL(`../public/playground/${example.path}`, import.meta.url), 'utf8');
    const result = inspect([{path: `${example.id}.demesne`, text}]);
    assert.ok(result.model, `${example.id}: ${result.error}`);
    assert.ok(result.model.objects.length, example.id);
    assert.ok(result.model.objects.some(object => object.policies.length), example.id);
  }
});

test('visual editing rewrites the selected declaration and recompiles its policies', () => {
  const before = inspect([file]);
  assert.equal(firstPermission(before).expression.text, rule);
  const after = inspect([file], edit);
  assert.equal(after.files[0]?.text, source.replace(rule, 'viewer + member'));
  assert.equal(firstPermission(after).expression.op, 'or');
  assert.notDeepEqual(firstPolicies(after), firstPolicies(before));
  assert.equal(file.text, source);
});

test('stale, invalid and injected edits are refused without poisoning the compiler', () => {
  assert.throws(() => inspect([file], {...edit, expected: 'viewer'}));
  assert.throws(() => inspect([file], {...edit, replacement: 'missing_relation'}));
  assert.throws(() => inspect([file], {...edit, replacement: 'viewer @rls maps delete'}));
  assert.equal(inspect([{...file, text: 'not a spec'}]).model, null);
  assert.ok(inspect([file]).model);
});

test('multifile edits retain source locations and leave other files unchanged', () => {
  const split = source.indexOf('object resource');
  const files: SourceFile[] = [{path: 'base.demesne', text: source.slice(0, split)}, {path: 'objects.demesne', text: source.slice(split)}];
  const permission = firstPermission(inspect(files));
  assert.equal(permission.source.file, 'objects.demesne');
  assert.throws(() => inspect(files, {...edit, path: 'base.demesne'}));
  const after = inspect(files, {...edit, path: 'objects.demesne', expected: permission.expression.text});
  assert.equal(after.files[0]?.text, files[0]?.text);
  assert.equal(after.files[1]?.text, files[1]?.text.replace(rule, 'viewer + member'));
});

test('the hosted workbench ships the CLI UI unchanged', async () => {
  for (const name of ['app.js', 'style.css', 'logo.png']) {
    const shared = await readFile(new URL(`../../crates/cli/src/visualise/assets/${name}`, import.meta.url));
    const hosted = await readFile(new URL(`../public/playground/${name}`, import.meta.url));
    assert.deepEqual(hosted, shared, name);
  }
});
