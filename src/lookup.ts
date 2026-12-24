// src/lookup.ts
//
// Callsign lookups for the live check-in logger. Each callsign is tried in order:
//   1. callsign_cache (this database), so a regular is looked up once, not every week
//   2. the KARC membership system (members → local hams → HamDB), when
//      MEMBERSHIP_LOOKUP_URL and NETS_LOOKUP_TOKEN are set
//   3. QRZ XML, when QRZ_USERNAME and QRZ_PASSWORD are set (needs a QRZ XML subscription)
//   4. HamDB (free, no key), skipped when the membership system already asked it
//   5. callook.info (free, no key, US calls only)
// Any source that errors is skipped; the net goes on with "not found" and net control
// types the name in.

export type LookupSource = "member" | "local_ham" | "hamdb" | "qrz" | "callook" | "not_found";

export type LookupResult = {
  callsign: string;
  name: string | null;
  source: LookupSource;
  is_member: boolean;
};

export interface LookupEnv {
  DB: D1Database;
  MEMBERSHIP_LOOKUP_URL?: string; // e.g. https://members.w4trc.org/api/nets/resolve
  NETS_LOOKUP_TOKEN?: string;     // secret shared with the membership worker
  QRZ_USERNAME?: string;          // optional secret
  QRZ_PASSWORD?: string;          // optional secret
}

export const MAX_LOOKUPS_PER_REQUEST = 10;
const USER_AGENT = "W4TRC-Nets/1.0 (nets.w4trc.org)";
const DAY_MS = 24 * 3600 * 1000;
// Membership changes week to week; FCC names almost never do.
const CACHE_TTL_MS: Record<string, number> = {
  member: 1 * DAY_MS,
  local_ham: 1 * DAY_MS,
  hamdb: 30 * DAY_MS,
  qrz: 30 * DAY_MS,
  callook: 30 * DAY_MS,
};

/** Upper-case a callsign and drop portable indicators (K1ABC/P, K1ABC/MOBILE, VE3/K1ABC → the longest part that is a callsign). */
export function normalizeLookupCallsign(raw: string): string | null {
  const calls = String(raw || "").toUpperCase().split("/")
    .map((part) => part.replace(/[^A-Z0-9]/g, ""))
    .filter((part) => part.length >= 3 && part.length <= 7 && /\d/.test(part) && /[A-Z]/.test(part));
  return calls.length ? calls.reduce((a, b) => (b.length > a.length ? b : a)) : null;
}

/** "JOHN Q DOE" → "John Q Doe"; keeps names that already have mixed case. */
export function tidyName(name: string | null | undefined): string | null {
  const n = String(name ?? "").trim().replace(/\s+/g, " ");
  if (!n) return null;
  if (n !== n.toUpperCase() && n !== n.toLowerCase()) return n;
  return n.toLowerCase().replace(/(^|[\s\-'])([a-z])/g, (_, p, c) => p + c.toUpperCase());
}

function joinName(...parts: (string | null | undefined)[]) {
  return tidyName(parts.filter((p) => p && String(p).trim()).join(" "));
}

/* ---------- cache ---------- */

async function readCache(env: LookupEnv, calls: string[]) {
  const map = new Map<string, LookupResult>();
  if (!calls.length) return map;
  const placeholders = calls.map((_, i) => `?${i + 1}`).join(", ");
  const { results } = await env.DB.prepare(
    `SELECT callsign, name, source, is_member, fetched_at FROM callsign_cache WHERE callsign IN (${placeholders})`
  ).bind(...calls).all();
  const now = Date.now();
  for (const r of (results ?? []) as any[]) {
    const ttl = CACHE_TTL_MS[r.source] ?? 0;
    const age = now - Date.parse(r.fetched_at);
    if (!(age >= 0 && age < ttl)) continue;
    map.set(r.callsign, { callsign: r.callsign, name: r.name ?? null, source: r.source, is_member: !!r.is_member });
  }
  return map;
}

async function writeCache(env: LookupEnv, rows: LookupResult[]) {
  const found = rows.filter((r) => r.source !== "not_found");
  if (!found.length) return;
  const now = new Date().toISOString();
  await env.DB.batch(found.map((r) => env.DB.prepare(
    `INSERT INTO callsign_cache (callsign, name, source, is_member, fetched_at) VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(callsign) DO UPDATE SET name = excluded.name, source = excluded.source,
       is_member = excluded.is_member, fetched_at = excluded.fetched_at`
  ).bind(r.callsign, r.name, r.source, r.is_member ? 1 : 0, now)));
}

/* ---------- sources ---------- */

async function fromMembership(env: LookupEnv, calls: string[]): Promise<Map<string, LookupResult> | null> {
  if (!env.MEMBERSHIP_LOOKUP_URL || !env.NETS_LOOKUP_TOKEN || !calls.length) return null;
  try {
    const r = await fetch(env.MEMBERSHIP_LOOKUP_URL, {
      method: "POST",
      headers: {
        "authorization": `Bearer ${env.NETS_LOOKUP_TOKEN}`,
        "content-type": "application/json",
        "user-agent": USER_AGENT,
      },
      body: JSON.stringify({ callsigns: calls }),
    });
    if (!r.ok) return null;
    const data = await r.json<any>();
    const map = new Map<string, LookupResult>();
    for (const x of (data?.results ?? []) as any[]) {
      const callsign = normalizeLookupCallsign(x?.callsign);
      if (!callsign) continue;
      const source: LookupSource = ["member", "local_ham", "hamdb"].includes(x.source) ? x.source : "not_found";
      map.set(callsign, { callsign, name: tidyName(x.name), source, is_member: source === "member" });
    }
    return map;
  } catch {
    return null;
  }
}

let qrzSessionKey: string | null = null;

function xmlTag(xml: string, tag: string) {
  const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`, "i"));
  return m ? m[1].trim() : null;
}

async function qrzLogin(env: LookupEnv) {
  const url = `https://xmldata.qrz.com/xml/current/?username=${encodeURIComponent(env.QRZ_USERNAME!)};password=${encodeURIComponent(env.QRZ_PASSWORD!)};agent=w4trc-nets`;
  const r = await fetch(url, { headers: { "user-agent": USER_AGENT } });
  if (!r.ok) return null;
  return xmlTag(await r.text(), "Key");
}

async function fromQrz(env: LookupEnv, call: string): Promise<LookupResult | null> {
  if (!env.QRZ_USERNAME || !env.QRZ_PASSWORD) return null;
  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!qrzSessionKey) qrzSessionKey = await qrzLogin(env);
      if (!qrzSessionKey) return null;
      const r = await fetch(
        `https://xmldata.qrz.com/xml/current/?s=${encodeURIComponent(qrzSessionKey)};callsign=${encodeURIComponent(call)}`,
        { headers: { "user-agent": USER_AGENT } }
      );
      if (!r.ok) return null;
      const xml = await r.text();
      const error = xmlTag(xml, "Error") ?? "";
      if (/session|invalid key|timeout/i.test(error)) { qrzSessionKey = null; continue; }
      if (!/<Callsign>/i.test(xml)) return null;
      const name = joinName(xmlTag(xml, "fname"), xmlTag(xml, "name"));
      return name ? { callsign: call, name, source: "qrz", is_member: false } : null;
    }
  } catch { /* fall through */ }
  return null;
}

async function fromHamdb(call: string): Promise<LookupResult | null> {
  try {
    const r = await fetch(`https://api.hamdb.org/v1/${encodeURIComponent(call)}/json/w4trc-nets`, {
      headers: { "user-agent": USER_AGENT },
    });
    if (!r.ok) return null;
    const ham = (await r.json<any>())?.hamdb?.callsign;
    if (!ham || ham.call === "NOT_FOUND") return null;
    const name = joinName(ham.fname, ham.mi, ham.name);
    return name ? { callsign: call, name, source: "hamdb", is_member: false } : null;
  } catch {
    return null;
  }
}

async function fromCallook(call: string): Promise<LookupResult | null> {
  try {
    const r = await fetch(`https://callook.info/${encodeURIComponent(call)}/json`, {
      headers: { "user-agent": USER_AGENT },
    });
    if (!r.ok) return null;
    const data = await r.json<any>();
    if (data?.status !== "VALID") return null;
    const name = tidyName(data?.name);
    return name ? { callsign: call, name, source: "callook", is_member: false } : null;
  } catch {
    return null;
  }
}

/* ---------- entry point ---------- */

export async function lookupCallsigns(env: LookupEnv, rawCalls: string[]): Promise<LookupResult[]> {
  const calls: string[] = [];
  for (const raw of rawCalls) {
    const c = normalizeLookupCallsign(raw);
    if (c && !calls.includes(c)) calls.push(c);
    if (calls.length >= MAX_LOOKUPS_PER_REQUEST) break;
  }
  if (!calls.length) return [];

  const out = await readCache(env, calls).catch(() => new Map<string, LookupResult>());
  const fresh: LookupResult[] = [];
  let missing = calls.filter((c) => !out.has(c));

  const membership = await fromMembership(env, missing);
  if (membership) {
    for (const [c, r] of membership) {
      if (r.source === "not_found" || !missing.includes(c)) continue;
      out.set(c, r);
      fresh.push(r);
    }
    missing = missing.filter((c) => !out.has(c));
  }

  await Promise.all(missing.map(async (c) => {
    const r =
      (await fromQrz(env, c)) ??
      (membership ? null : await fromHamdb(c)) ??
      (await fromCallook(c));
    if (r) { out.set(c, r); fresh.push(r); }
  }));

  await writeCache(env, fresh).catch(() => {});

  return calls.map((c) => out.get(c) ?? { callsign: c, name: null, source: "not_found", is_member: false });
}
