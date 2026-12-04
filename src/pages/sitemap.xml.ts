// free signals: https://194-242-56-10.sslip.io/m/gh
import type { APIRoute } from 'astro';
import { buildSitemapXml } from '../lib/sitemap';

export const prerender = true;

export const GET: APIRoute = () =>
  new Response(buildSitemapXml(), {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    },
  });
