import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { frontmatter, loadDocs } from "../src/docs.js";
import { connect } from "./helpers.js";

const DOCS = fileURLToPath(new URL("./fixtures/docs/", import.meta.url));
const COPY = fileURLToPath(new URL("../scripts/copy-docs.mjs", import.meta.url));

describe("frontmatter", () => {
  it("reads quoted and plain scalars and skips nested maps", () => {
    const { fields, body } = frontmatter('---\ntitle: "A \\"quoted\\" title"\ndescription: plain words\nsidebar:\n  label: x\n---\n\nBody\n');
    expect(Object.fromEntries(fields)).toEqual({ title: 'A "quoted" title', description: "plain words" });
    expect(body).toBe("\nBody\n");
  });
});

describe("loadDocs", () => {
  it("makes each markdown page a resource, titled and linked", () => {
    const pages = loadDocs(DOCS);
    expect(pages.map((p) => [p.slug, p.title, p.description])).toEqual([
      ["guide/deep", "Deep: it's nested", null],
      ["intro", "Getting started: one spec, two floors", "A fixture page with a description."],
      ["plain", "A page without frontmatter", null],
    ]);
    const intro = pages.find((p) => p.slug === "intro");
    expect(intro?.text).toBe(
      "# Getting started: one spec, two floors\n\nRead [the deep page](demesne://docs/guide/deep#later) next, and [the plain page](demesne://docs/plain).\nA link to [elsewhere](missing.md) stays as it is.\n\n```demesne\npermission view = owner @rls maps select\n```\n",
    );
    expect(pages.find((p) => p.slug === "plain")?.text.startsWith("# A page without frontmatter\n")).toBe(true);
  });

  it("offers nothing when the guide is absent", () => {
    expect(loadDocs(join(DOCS, "nowhere"))).toEqual([]);
  });

  it("serves the pages over MCP", async () => {
    const client = await connect();
    const { resources } = await client.listResources();
    expect(resources.map((r) => r.uri)).toEqual(["demesne://docs/guide/deep", "demesne://docs/intro", "demesne://docs/plain"]);
    expect(resources.find((r) => r.uri === "demesne://docs/intro")).toMatchObject({ title: "Getting started: one spec, two floors", description: "A fixture page with a description.", mimeType: "text/markdown" });
    const page = await client.readResource({ uri: "demesne://docs/guide/deep" });
    expect(page.contents[0]).toMatchObject({ uri: "demesne://docs/guide/deep", mimeType: "text/markdown" });
    expect((page.contents[0] as { text: string }).text.startsWith("# Deep: it's nested\n\nA page one directory down")).toBe(true);
  });
});

describe("copy-docs", () => {
  it("copies only the markdown pages, keeping their directories", () => {
    const out = mkdtempSync(join(tmpdir(), "demesne-mcp-docs-"));
    try {
      execFileSync(process.execPath, [COPY, DOCS, out], { stdio: "pipe" });
      expect(readdirSync(out).sort()).toEqual(["guide", "intro.md", "plain.md"]);
      expect(existsSync(join(out, "guide", "deep.md"))).toBe(true);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });

  it("leaves an empty guide when there is none to copy", () => {
    const out = mkdtempSync(join(tmpdir(), "demesne-mcp-docs-"));
    try {
      execFileSync(process.execPath, [COPY, join(out, "missing"), join(out, "docs")], { stdio: "pipe" });
      expect(readdirSync(join(out, "docs"))).toEqual([]);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });
});
