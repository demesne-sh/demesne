import { describe, expect, it } from "vitest";
import { readOnlyDsn, redactor } from "../src/dsn.js";

describe("readOnlyDsn", () => {
  it("puts the read-only settings first in a URL's query, where the first of a key wins", () => {
    expect(readOnlyDsn("postgres://u:p@h:5432/db")).toBe("postgres://u:p@h:5432/db?default_transaction_read_only=on&target_session_attrs=read-only");
    expect(readOnlyDsn("postgresql://u@h/db?default_transaction_read_only=off&sslmode=require")).toBe(
      "postgresql://u@h/db?default_transaction_read_only=on&target_session_attrs=read-only&default_transaction_read_only=off&sslmode=require",
    );
    expect(readOnlyDsn("postgres://u@h/db?")).toBe("postgres://u@h/db?default_transaction_read_only=on&target_session_attrs=read-only");
    expect(readOnlyDsn("postgres://u@h1:1,h2:2/db#x?y")).toBe("postgres://u@h1:1,h2:2/db?default_transaction_read_only=on&target_session_attrs=read-only#x?y");
  });

  it("puts them last in a keyword/value string, where the last of a key wins", () => {
    expect(readOnlyDsn("host=/tmp user=me default_transaction_read_only=off")).toBe(
      "host=/tmp user=me default_transaction_read_only=off default_transaction_read_only=on target_session_attrs=read-only",
    );
    expect(readOnlyDsn("host=/tmp password=  ")).toBe("host=/tmp password='' default_transaction_read_only=on target_session_attrs=read-only");
  });
});

describe("redactor", () => {
  const env = {};

  it("hides a URL's password and the whole connection string", () => {
    const dsn = "postgres://alice:Hunter2-pass@db.internal:5432/app";
    const redact = redactor(dsn, env);
    expect(redact(`could not use ${dsn}`)).toBe("could not use [redacted]");
    expect(redact("password Hunter2-pass was refused")).toBe("password [redacted] was refused");
    expect(redact("postgres://bob:other@x/y")).toBe("postgres://bob:[redacted]@x/y");
  });

  it("hides a percent-encoded password in both spellings", () => {
    const redact = redactor("postgres://alice:p%40ss%2Fword@h/db", env);
    expect(redact("p@ss/word and p%40ss%2Fword")).toBe("[redacted] and [redacted]");
  });

  it("hides a keyword/value password, quoted or not, and PGPASSWORD", () => {
    expect(redactor("host=h password='two words' dbname=d", env)("two words")).toBe("[redacted]");
    expect(redactor("host=h password=secretly", env)("x password=anything y")).toBe("x password=[redacted] y");
    expect(redactor("host=h", { PGPASSWORD: "from-the-env" })("from-the-env")).toBe("[redacted]");
  });
});
