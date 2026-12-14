export type SnippetSource =
  | {kind: 'spec'}
  | {kind: 'excerpt'; files: string[]}
  | {kind: 'context'; name: string}
  | {kind: 'invalid'; context: string | null}
  | {kind: 'unannotated'};

export interface Snippet {
  page: string;
  index: number;
  line: number;
  text: string;
  source: SnippetSource;
}

export const snippetMarker = '// snippet';

const fence = /^([ \t]*)```demesne(?:[ \t]+([^\n]*))?\n([\s\S]*?)^\1```[ \t]*$/gm;

export function parseSource(meta: string): SnippetSource {
  const fields = new Map<string, string>();
  let invalid = false;
  let spec = false;
  for (const token of meta.trim().split(/\s+/).filter(Boolean)) {
    if (token === 'invalid') {
      invalid = true;
      continue;
    }
    if (token === 'spec') {
      spec = true;
      continue;
    }
    const match = token.match(/^(from|context)=(\S+)$/);
    if (!match?.[1] || !match[2]) throw new Error(`Unknown snippet annotation "${token}". Use spec, from=<files>, context=<name> or invalid.`);
    if (fields.has(match[1])) throw new Error(`The snippet annotation repeats ${match[1]}=.`);
    fields.set(match[1], match[2]);
  }
  const from = fields.get('from');
  const context = fields.get('context');
  if ((spec || from !== undefined) && fields.size + Number(invalid) + Number(spec) > 1) throw new Error('A whole spec or a from= excerpt takes no other annotation.');
  if (spec) return {kind: 'spec'};
  if (from !== undefined) return {kind: 'excerpt', files: from.split(',')};
  if (invalid) return {kind: 'invalid', context: context ?? null};
  if (context !== undefined) return {kind: 'context', name: context};
  return {kind: 'unannotated'};
}

export function parseSnippets(page: string, markdown: string): Snippet[] {
  const snippets: Snippet[] = [];
  for (const match of markdown.matchAll(fence)) {
    const indent = match[1] ?? '';
    snippets.push({
      page,
      index: snippets.length,
      line: markdown.slice(0, match.index).split('\n').length,
      text: (match[3] ?? '').split('\n').map(line => (line.startsWith(indent) ? line.slice(indent.length) : line.trimStart())).join('\n'),
      source: parseSource(match[2] ?? ''),
    });
  }
  return snippets;
}

export function snippetId(page: string, text: string): string {
  let hash = 0x811c9dc5;
  for (const character of `${page}\n${text.replace(/\n+$/, '')}`) {
    hash ^= character.codePointAt(0) ?? 0;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `${page}-${hash.toString(36)}`;
}

export function normalize(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export const elision = '…';

export function elides(snippet: string): boolean {
  return snippet.includes(elision);
}

export function excerptOf(source: string, snippet: string): boolean {
  const haystack = normalize(source);
  let from = 0;
  for (const part of normalize(snippet).split(elision).map(text => text.trim()).filter(Boolean)) {
    const at = haystack.indexOf(part, from);
    if (at < 0) return false;
    from = at + part.length;
  }
  return true;
}

export function compose(context: string, snippet: string): string {
  const lines = context.split('\n');
  const markers = lines.flatMap((line, index) => (line.trim() === snippetMarker ? [index] : []));
  if (markers.length > 1) throw new Error(`A context holds at most one "${snippetMarker}" marker.`);
  const body = snippet.replace(/\n+$/, '').split('\n');
  const at = markers[0];
  if (at === undefined) return `${context.replace(/\n+$/, '')}\n\n${body.join('\n')}\n`;
  const indent = lines[at]?.match(/^\s*/)?.[0] ?? '';
  return [...lines.slice(0, at), ...body.map(line => (line ? indent + line : line)), ...lines.slice(at + 1)].join('\n');
}
