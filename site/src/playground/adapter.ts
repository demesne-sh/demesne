import {errorMessage} from './compile.ts';
import type {Example, Inspection, PermissionEdit, SourceFile, WorkerRequest, WorkerResponse} from './types.ts';

interface Workbench {
  reload(): Promise<void>;
  hasChanges(): boolean;
  report(message: string): void;
}

interface Draft {
  path: string;
  original: string;
  text: string;
}

type RequestBody = Draft & Partial<Omit<PermissionEdit, 'path'>>;

interface Adapter {
  request(path: string, body?: RequestBody): Promise<Inspection>;
  connect(workbench: Workbench): void;
}

declare global {
  var demesneAdapter: Adapter | undefined;
}

const maxFiles = 64;
const maxBytes = 4 * 1024 * 1024;
const worker = new Worker(new URL('./worker.js', import.meta.url), {type: 'module'});
const pending = new Map<number, {resolve: (result: Inspection) => void; reject: (error: Error) => void}>();
let sequence = 0;

worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
  const response = event.data;
  const request = pending.get(response.id);
  if (!request) return;
  pending.delete(response.id);
  if ('error' in response) request.reject(new Error(response.error));
  else request.resolve(response.result);
};
worker.onerror = () => {
  for (const request of pending.values()) request.reject(new Error('The compiler could not load. Reload the playground to try again.'));
  pending.clear();
};

function inspect(files: SourceFile[], edit?: PermissionEdit): Promise<Inspection> {
  return new Promise((resolve, reject) => {
    sequence += 1;
    pending.set(sequence, {resolve, reject});
    const request: WorkerRequest = {id: sequence, files, edit};
    worker.postMessage(request);
  });
}

function element<T extends Element>(selector: string, type: abstract new () => T): T {
  const node = document.querySelector(selector);
  if (!(node instanceof type)) throw new Error(`The workbench has no ${selector}.`);
  return node;
}

function create<K extends keyof HTMLElementTagNameMap>(tag: K, properties: Partial<HTMLElementTagNameMap[K]> = {}): HTMLElementTagNameMap[K] {
  return Object.assign(document.createElement(tag), properties);
}

function download(file: SourceFile): void {
  const url = URL.createObjectURL(new Blob([file.text], {type: 'text/plain;charset=utf-8'}));
  const link = create('a', {href: url, download: file.path.split('/').at(-1) ?? file.path});
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function permissionEdit(body: RequestBody): PermissionEdit {
  const {path, object, verb, expected, replacement} = body;
  if (object === undefined || verb === undefined || expected === undefined || replacement === undefined) throw new Error('The visual edit is incomplete.');
  return {path, object, verb, expected, replacement};
}

async function loadExamples(): Promise<Example[]> {
  const response = await fetch('./examples.json');
  if (!response.ok) throw new Error('The examples could not load.');
  return (await response.json()) as Example[];
}

const examples = await loadExamples();

async function readExample(name: string): Promise<SourceFile[]> {
  const example = examples.find(candidate => candidate.id === name);
  if (!example) throw new Error('Unknown example. Choose one from the examples menu.');
  const response = await fetch(example.path);
  if (!response.ok) throw new Error('The example could not load. Try again.');
  return [{path: `${example.id}.demesne`, text: await response.text()}];
}

function isSourceFile(value: unknown): value is SourceFile {
  return typeof value === 'object' && value !== null && 'path' in value && 'text' in value && typeof value.path === 'string' && typeof value.text === 'string';
}

async function readSnippet(id: string): Promise<SourceFile[]> {
  if (!/^[a-z0-9-]+$/.test(id)) throw new Error('Unknown snippet.');
  const response = await fetch(`./snippets/${id}.json`);
  if (!response.ok) throw new Error('The snippet could not load.');
  const files: unknown = await response.json();
  if (!Array.isArray(files) || !files.length || !files.every(isSourceFile)) throw new Error('The snippet is malformed.');
  return files;
}

async function initialFiles(): Promise<SourceFile[]> {
  const url = new URL(location.href);
  const snippet = url.searchParams.get('snippet');
  if (snippet) {
    try {
      return await readSnippet(snippet);
    } catch (error) {
      console.warn(`Opening the default example: ${errorMessage(error)}`);
      url.searchParams.delete('snippet');
      history.replaceState(null, '', url);
    }
  }
  const requested = url.searchParams.get('example') ?? 'example';
  return readExample(examples.some(example => example.id === requested) ? requested : 'example');
}

function checkLimits(next: SourceFile[]): void {
  if (next.length > maxFiles || new Set(next.map(file => file.path)).size !== next.length) throw new Error(`Open up to ${maxFiles} files with distinct names.`);
  if (new TextEncoder().encode(next.map(file => file.text).join('')).length > maxBytes) throw new Error('Open specs up to 4 MiB in total.');
}

let files = await initialFiles();

function connect(workbench: Workbench): void {
  const select = create('select');
  select.setAttribute('aria-label', 'Open an example');
  select.append(create('option', {value: '', textContent: 'Examples'}));
  for (const example of examples) select.append(create('option', {value: example.id, textContent: example.title}));
  const input = create('input', {type: 'file', accept: '.demesne,.txt', multiple: true, hidden: true});
  const open = create('button', {textContent: 'Open files'});
  const exportFile = create('button', {textContent: 'Download', title: 'Download the selected source file'});
  let opening = false;

  async function replace(read: () => Promise<SourceFile[]>, example?: string): Promise<void> {
    if (opening) return;
    opening = true;
    select.disabled = true;
    open.disabled = true;
    try {
      const next = await read();
      checkLimits(next);
      if (workbench.hasChanges() && !confirm('Discard unsaved edits and open another spec?')) return;
      files = next;
      const url = new URL(location.href);
      url.searchParams.delete('snippet');
      if (example) url.searchParams.set('example', example);
      else url.searchParams.delete('example');
      history.replaceState(null, '', url);
      await workbench.reload();
    } catch (error) {
      workbench.report(errorMessage(error));
    } finally {
      opening = false;
      select.disabled = false;
      open.disabled = false;
    }
  }

  select.onchange = async () => {
    const name = select.value;
    select.value = '';
    if (name) await replace(() => readExample(name), name);
  };
  open.onclick = () => input.click();
  input.onchange = async () => {
    const selected = [...(input.files ?? [])];
    input.value = '';
    if (!selected.length) return;
    await replace(async () => {
      if (selected.reduce((sum, file) => sum + file.size, 0) > maxBytes) throw new Error('Open specs up to 4 MiB in total.');
      return Promise.all(selected.map(async file => ({path: file.name, text: await file.text()})));
    });
  };
  exportFile.onclick = () => {
    const chosen = files[Number(element('#files', HTMLSelectElement).value) || 0];
    if (chosen) download({path: chosen.path, text: element('#source', HTMLTextAreaElement).value});
  };

  const actions = create('div', {className: 'workspace-actions'});
  actions.append(select, open, exportFile, input, element('#reload', HTMLButtonElement));
  element('header', HTMLElement).append(actions);
  element('.workspace-label', HTMLElement).textContent = 'PLAYGROUND';
  element('.sidebar-footer', HTMLElement).replaceChildren(document.createTextNode('Local files'), element('#version', HTMLElement));
  const saveLabel = element('#save', HTMLButtonElement).firstChild;
  if (saveLabel) saveLabel.textContent = 'Review & download ';
  element('#review h2', HTMLElement).textContent = 'Review before downloading';
  element('#review p', HTMLElement).textContent = 'Download the selected spec file. Apply database changes through your usual migration workflow.';
  element('#confirm', HTMLButtonElement).textContent = 'Download file';
}

async function request(path: string, body?: RequestBody): Promise<Inspection> {
  if (path === 'state') return inspect(files);
  if (path !== 'validate' && path !== 'edit' && path !== 'save') throw new Error('This operation needs the native CLI.');
  if (!body) throw new Error('The request carried no draft.');
  const baseline = files;
  const index = files.findIndex(file => file.path === body.path);
  if (files[index]?.text !== body.original) throw new Error('The file changed. Reload it before editing.');
  const documents = files.map((file, position) => (position === index ? {...file, text: body.text} : {...file}));
  const result = await inspect(documents, path === 'edit' ? permissionEdit(body) : undefined);
  if (baseline !== files) throw new Error('The workspace changed during this request. Try again.');
  if (path === 'save') {
    if (!result.model) throw new Error(result.error ?? 'The spec has errors.');
    const saved = result.files[index];
    if (saved) download(saved);
    files = result.files;
  }
  return result;
}

globalThis.demesneAdapter = {request, connect};
await import(new URL('./app.js', import.meta.url).href);
