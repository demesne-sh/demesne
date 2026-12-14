import type {Code, Html, Link, Parent, Root, RootContent} from 'mdast';
import {renderDiagrams} from './mermaid.ts';
import {parseSource, snippetId} from './snippets.ts';
import {repositoryUrl} from '../site.ts';

interface MarkdownFile {
  path?: string;
  history?: string[];
}

function pageOf(file: MarkdownFile): string | null {
  const path = file.path ?? file.history?.at(-1) ?? '';
  const match = path.match(/[\\/]docs[\\/]([^\\/]+)\.md$/);
  return match?.[1] ?? null;
}

export function docsHref(url: string): string {
  const page = url.match(/^([a-z0-9-]+)\.md(#[^)]*)?$/i);
  if (page?.[1]) return `/docs/${page[1] === 'index' || page[1] === 'README' ? '' : `${page[1]}/`}${page[2] ?? ''}`;
  if (url.startsWith('../')) return `${repositoryUrl}/blob/main/${url.slice(3)}`;
  return url;
}

function playgroundLink(id: string): Html {
  return {type: 'html', value: `<p class="playground-link"><a href="/playground/?snippet=${id}">Open in playground <span aria-hidden="true">↗</span></a></p>`};
}

function hasChildren(node: RootContent | Root): node is RootContent & Parent {
  return 'children' in node && Array.isArray(node.children);
}

interface Diagram {
  parent: Root | Parent;
  code: Code;
}

function walk(parent: Root | Parent, page: string, diagrams: Diagram[]): void {
  for (let index = parent.children.length - 1; index >= 0; index -= 1) {
    const node = parent.children[index];
    if (!node) continue;
    if (node.type === 'link') {
      const link: Link = node;
      link.url = docsHref(link.url);
    }
    if (node.type === 'code' && node.lang === 'demesne') {
      const code: Code = node;
      const source = parseSource(code.meta ?? '');
      code.meta = null;
      if (source.kind === 'spec' || source.kind === 'excerpt' || source.kind === 'context') parent.children.splice(index + 1, 0, playgroundLink(snippetId(page, code.value)));
    }
    if (node.type === 'code' && node.lang === 'mermaid') diagrams.push({parent, code: node});
    if (hasChildren(node)) walk(node, page, diagrams);
  }
}

export function remarkDocs() {
  return async (tree: Root, file: MarkdownFile): Promise<void> => {
    const page = pageOf(file);
    if (!page) return;
    const diagrams: Diagram[] = [];
    walk(tree, page, diagrams);
    if (!diagrams.length) return;
    const svgs = await renderDiagrams(diagrams.map(diagram => diagram.code.value), `diagram-${page}`);
    diagrams.forEach(({parent, code}, index) => {
      const figure: Html = {type: 'html', value: `<figure class="diagram">${svgs[index] ?? ''}</figure>`};
      parent.children.splice(parent.children.indexOf(code), 1, figure);
    });
  };
}
