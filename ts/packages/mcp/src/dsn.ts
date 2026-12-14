export const DATABASE_URL_VARIABLE = "DEMESNE_DATABASE_URL";

export const READ_ONLY_SETTINGS: readonly (readonly [string, string])[] = [
  ["default_transaction_read_only", "on"],
  ["target_session_attrs", "read-only"],
];

const REDACTED = "[redacted]";
const MIN_SECRET_LENGTH = 4;

function isUrl(dsn: string): boolean {
  return /^postgres(?:ql)?:\/\//i.test(dsn);
}

export function readOnlyDsn(dsn: string): string {
  if (isUrl(dsn)) {
    const query = READ_ONLY_SETTINGS.map(([key, value]) => `${key}=${value}`).join("&");
    const hash = dsn.indexOf("#");
    const head = hash < 0 ? dsn : dsn.slice(0, hash);
    const tail = hash < 0 ? "" : dsn.slice(hash);
    const mark = head.indexOf("?");
    if (mark < 0) {
      return `${head}?${query}${tail}`;
    }
    const rest = head.slice(mark + 1);
    return `${head.slice(0, mark + 1)}${query}${rest === "" ? "" : `&${rest}`}${tail}`;
  }
  const trimmed = dsn.trimEnd();
  const closed = trimmed.endsWith("=") ? `${trimmed}''` : trimmed;
  const settings = READ_ONLY_SETTINGS.map(([key, value]) => `${key}=${value}`).join(" ");
  return closed === "" ? settings : `${closed} ${settings}`;
}

function urlPassword(dsn: string): string | undefined {
  const match = /^postgres(?:ql)?:\/\/([^/?#]*)@/i.exec(dsn);
  const userinfo = match?.[1];
  if (userinfo === undefined) {
    return undefined;
  }
  const colon = userinfo.indexOf(":");
  return colon < 0 ? undefined : userinfo.slice(colon + 1);
}

function keywordPassword(dsn: string): string | undefined {
  const match = /(?:^|\s)password\s*=\s*('(?:[^'\\]|\\.)*'|\S+)/.exec(dsn);
  const raw = match?.[1];
  if (raw === undefined) {
    return undefined;
  }
  return raw.startsWith("'") ? raw.slice(1, -1).replace(/\\(.)/g, "$1") : raw.replace(/\\(.)/g, "$1");
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

export function redactor(dsn: string, env: NodeJS.ProcessEnv = process.env): (text: string) => string {
  const secrets = new Set<string>([dsn, readOnlyDsn(dsn)]);
  const password = isUrl(dsn) ? urlPassword(dsn) : keywordPassword(dsn);
  for (const candidate of [password, password === undefined ? undefined : decoded(password), env["PGPASSWORD"]]) {
    if (candidate !== undefined && candidate.length >= MIN_SECRET_LENGTH) {
      secrets.add(candidate);
    }
  }
  const ordered = [...secrets].filter((s) => s.length > 0).sort((a, b) => b.length - a.length);
  return (text: string) => {
    let out = text;
    for (const secret of ordered) {
      out = out.split(secret).join(REDACTED);
    }
    return out
      .replace(/(postgres(?:ql)?:\/\/[^\s:/@]*):[^\s@/]*@/gi, `$1:${REDACTED}@`)
      .replace(/(\bpassword\s*=\s*)('(?:[^'\\]|\\.)*'|[^\s'`]+)/gi, `$1${REDACTED}`);
  };
}
