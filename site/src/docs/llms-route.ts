import {getCollection} from 'astro:content';
import {pageOfEntry, type LlmsPage} from './llms.ts';

export async function llmsPages(): Promise<LlmsPage[]> {
  return (await getCollection('docs')).map(entry => ({page: pageOfEntry(entry.id), title: entry.data.title, body: entry.body ?? ''}));
}

export function siteOf(site: URL | undefined): URL {
  if (!site) throw new Error('Set site in astro.config.ts: llms.txt links are absolute.');
  return site;
}

export function text(body: string): Response {
  return new Response(body, {headers: {'Content-Type': 'text/plain; charset=utf-8'}});
}
