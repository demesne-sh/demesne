import { z } from "zod";

export const MAX_FILE_BYTES = 1_048_576;
export const MAX_FILES = 64;

const SEGMENT = "[A-Za-z0-9_][A-Za-z0-9_.-]*";
const SPEC_PATH = new RegExp(`^(?:${SEGMENT}/)*${SEGMENT}\\.demesne$`);

export const specPath = z
  .string()
  .max(200)
  .regex(SPEC_PATH, "a spec path is relative, separated by '/', ends in .demesne, and no segment starts with '.' or '-'");

export const specFile = z.object({
  path: specPath.describe("The file's name as the spec's diagnostics should show it, such as authz/core.demesne. It is never read from disk."),
  text: z.string().max(MAX_FILE_BYTES).describe("The file's full text."),
});

export const specFiles = z
  .array(specFile)
  .min(1)
  .max(MAX_FILES)
  .superRefine((files, ctx) => {
    const seen = new Set<string>();
    for (const file of files) {
      const key = file.path.toLowerCase();
      if (seen.has(key)) {
        ctx.addIssue({ code: "custom", message: `${file.path} is given more than once` });
      }
      seen.add(key);
    }
    for (const file of files) {
      const prefix = `${file.path.toLowerCase()}/`;
      if (files.some((other) => other.path.toLowerCase().startsWith(prefix))) {
        ctx.addIssue({ code: "custom", message: `${file.path} is both a file and a directory of another file` });
      }
    }
  })
  .describe(
    "The spec, as one file or several in order: each file may refer to what the files before it declare, and may `replace` a declaration of theirs.",
  );

export const carries = z
  .array(z.string().regex(/^[^\s,]+$/, "a claim key is non-empty and has no comma or whitespace"))
  .max(64)
  .optional()
  .describe("Claim keys every request carries, so no warning takes one of them as missing (the CLI's --carries).");

export function carriesArgs(keys: readonly string[] | undefined): string[] {
  return keys !== undefined && keys.length > 0 ? [`--carries=${keys.join(",")}`] : [];
}

export const identifier = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "an identifier from the spec");
