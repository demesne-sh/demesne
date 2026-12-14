import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const DOCS_SCHEME = "demesne://docs/";

export interface DocPage {
  readonly slug: string;
  readonly uri: string;
  readonly title: string;
  readonly description: string | null;
  readonly text: string;
}

interface Frontmatter {
  readonly fields: ReadonlyMap<string, string>;
  readonly body: string;
}

function scalar(raw: string): string {
  const value = raw.trim();
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    try {
      return JSON.parse(value) as string;
    } catch {
      return value.slice(1, -1);
    }
  }
  if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
    return value.slice(1, -1).replace(/''/g, "'");
  }
  return value;
}

export function frontmatter(source: string): Frontmatter {
  const text = source.replace(/^﻿/, "").replace(/\r\n/g, "\n");
  if (!text.startsWith("---\n")) {
    return { fields: new Map(), body: text };
  }
  const end = text.indexOf("\n---", 3);
  if (end < 0) {
    return { fields: new Map(), body: text };
  }
  const after = text.indexOf("\n", end + 4);
  const body = after < 0 ? "" : text.slice(after + 1);
  const fields = new Map<string, string>();
  for (const line of text.slice(4, end).split("\n")) {
    const match = /^([A-Za-z_][\w-]*):(.*)$/.exec(line);
    if (match?.[1] !== undefined && match[2] !== undefined && match[2].trim() !== "") {
      fields.set(match[1], scalar(match[2]));
    }
  }
  return { fields, body };
}

function pages(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...pages(path));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(path);
    }
  }
  return out;
}

function linked(body: string, slugs: ReadonlySet<string>): string {
  return body.replace(/\]\(([A-Za-z0-9_./-]+)\.md(#[^)\s]*)?\)/g, (whole, slug: string, anchor: string | undefined) =>
    slugs.has(slug) ? `](${DOCS_SCHEME}${slug}${anchor ?? ""})` : whole,
  );
}

function plainFences(body: string): string {
  return body.replace(/^([ \t]*```demesne)[ \t][^\n]*$/gm, "$1");
}

export function loadDocs(dir: string): DocPage[] {
  if (!existsSync(dir)) {
    return [];
  }
  const files = pages(dir).sort();
  const slugs = new Set(files.map((file) => relative(dir, file).split(sep).join("/").replace(/\.md$/, "")));
  return files.map((file) => {
    const slug = relative(dir, file).split(sep).join("/").replace(/\.md$/, "");
    const { fields, body } = frontmatter(readFileSync(file, "utf8"));
    const heading = /^#\s+(.+)$/m.exec(body)?.[1]?.trim();
    const title = fields.get("title") ?? heading ?? slug;
    const lead = body.trimStart();
    const text = plainFences(linked(lead.startsWith("# ") ? lead : `# ${title}\n\n${lead}`, slugs));
    return { slug, uri: `${DOCS_SCHEME}${slug}`, title, description: fields.get("description") ?? null, text };
  });
}
