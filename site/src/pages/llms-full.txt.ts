import type {APIRoute} from 'astro';
import {llmsFull} from '../docs/llms.ts';
import {llmsPages, siteOf, text} from '../docs/llms-route.ts';

export const GET: APIRoute = async ({site}) => text(llmsFull(await llmsPages(), siteOf(site)));
