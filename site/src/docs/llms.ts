import {docsHref} from './remark-docs.ts';
import {pagePath, sidebar} from './sidebar.ts';

export interface LlmsPage {
  page: string;
  title: string;
  body: string;
}

export const project = {
  name: 'Demesne',
  description: 'Demesne compiles one authorization spec into Postgres Row-Level Security and typed application checks in TypeScript, Go and Rust.',
  details: [
    'A spec is one or more `.demesne` files. Validate a draft with `npx @demesne-sh/cli validate <spec.demesne>`, inspect the model with `inspect <spec.demesne> --format json`, and print the SQL with `emit <spec.demesne>`.',
    'Postgres enforces the generated policies; there is no separate authorization service. The application checks what RLS cannot express through the generated capability map.',
  ],
};

export function pageOfEntry(id: string): string {
  return id === 'docs' ? 'index' : id.replace(/^docs\//, '');
}

function absolute(site: URL, href: string): string {
  return href.startsWith('/') ? new URL(href, site).href : href;
}

export function plainMarkdown(body: string, site: URL): string {
  return body
    .replace(/^([ \t]*```demesne)[^\n]*$/gm, '$1')
    .replace(/\]\(([^)\s]+)\)/g, (_match, url: string) => `](${absolute(site, docsHref(url))})`);
}

function ordered(pages: LlmsPage[]): LlmsPage[] {
  const byPage = new Map(pages.map(page => [page.page, page]));
  const order = sidebar.flatMap(group => group.pages);
  const missing = pages.filter(page => !order.includes(page.page)).map(page => page.page);
  if (missing.length) throw new Error(`Pages missing from the sidebar: ${missing.join(', ')}`);
  return order.flatMap(page => {
    const found = byPage.get(page);
    return found ? [found] : [];
  });
}

export function llmsIndex(pages: LlmsPage[], site: URL): string {
  const titles = new Map(ordered(pages).map(page => [page.page, page.title]));
  const lines = [`# ${project.name}`, '', `> ${project.description}`, '', ...project.details.flatMap(detail => [detail, ''])];
  for (const group of sidebar) {
    lines.push(`## ${group.label}`, '');
    for (const page of group.pages) {
      const title = titles.get(page);
      if (title) lines.push(`- [${title}](${new URL(pagePath(page), site).href})`);
    }
    lines.push('');
  }
  lines.push('## Optional', '', `- [Full guide in one file](${new URL('/llms-full.txt', site).href})`, `- [Playground](${new URL('/playground/', site).href}): edit a spec and see the policies it compiles to`, '');
  return lines.join('\n');
}

export function llmsFull(pages: LlmsPage[], site: URL): string {
  const parts = [`# ${project.name}`, '', `> ${project.description}`, ''];
  for (const page of ordered(pages)) parts.push(`# ${page.title}`, '', `Source: ${new URL(pagePath(page.page), site).href}`, '', plainMarkdown(page.body, site).trim(), '');
  return parts.join('\n');
}
