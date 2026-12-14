import type {Inspection, Model, PermissionEdit, SourceFile} from './types.ts';

export interface RunOutput {
  readonly code: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  free(): void;
}

export type Run = (args: string[], paths: string[], blob: Uint8Array, lengths: Uint32Array) => RunOutput;
export type Rewrite = (source: string, line: number, verb: string, expected: string, replacement: string) => string;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function inspect(run: Run, documents: readonly SourceFile[]): Model {
  const chunks = documents.map(file => encoder.encode(file.text));
  const lengths = Uint32Array.from(chunks, chunk => chunk.length);
  const blob = new Uint8Array(lengths.reduce((sum, length) => sum + length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    blob.set(chunk, offset);
    offset += chunk.length;
  }
  const paths = documents.map(file => file.path);
  const result = run(['inspect', ...paths, '--format', 'json'], paths, blob, lengths);
  try {
    if (result.code !== 0) throw new Error(decoder.decode(result.stderr));
    return JSON.parse(decoder.decode(result.stdout)) as Model;
  } finally {
    result.free();
  }
}

function applyEdit(rewrite: Rewrite, model: Model, documents: SourceFile[], edit: PermissionEdit): void {
  const object = model.objects.find(candidate => candidate.name === edit.object);
  if (!object) throw new Error('Unknown object.');
  if (object.template) throw new Error('Edit shared templates in source.');
  const permission = object.permissions.find(candidate => candidate.name === edit.verb);
  if (!permission) throw new Error('Unknown permission.');
  if (permission.source.file !== edit.path) throw new Error('Open the permission’s source file before editing its rule.');
  const file = documents.find(candidate => candidate.path === edit.path);
  if (!file) throw new Error('The permission’s source file is not open.');
  file.text = rewrite(file.text, permission.source.line, edit.verb, edit.expected, edit.replacement);
}

export function compile(run: Run, rewrite: Rewrite, files: readonly SourceFile[], edit?: PermissionEdit): Inspection {
  const documents = files.map(file => ({...file}));
  try {
    let model = inspect(run, documents);
    if (edit) {
      applyEdit(rewrite, model, documents, edit);
      model = inspect(run, documents);
    }
    return {files: documents, model, error: null, database: false};
  } catch (error) {
    if (edit) throw error;
    return {files: documents, model: null, error: errorMessage(error), database: false};
  }
}
