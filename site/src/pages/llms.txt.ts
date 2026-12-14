import type {APIRoute} from 'astro';
import {llmsIndex} from '../docs/llms.ts';
import {llmsPages, siteOf, text} from '../docs/llms-route.ts';

export const GET: APIRoute = async ({site}) => text(llmsIndex(await llmsPages(), siteOf(site)));
