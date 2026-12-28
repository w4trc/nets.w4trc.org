// src/announce.ts
// Posts about the weekly net through TryPost (Facebook and Discord).
// The cron trigger runs every hour; what is due depends on the local day and hour:
//   3 days before, from noon:  Discord asks for net control, if nobody has it
//   the day before, from 10am: net control has it: announce the net. Nobody does: Discord last call
//   the day of, 3pm to 8pm:    announce the net if it wasn't yet; Discord asks once more if it's still open
// Every hour looks at the roster again, so a late signup gets announced the same day.

export type Target = "facebook" | "discord";
export type Kind = "call" | "last_call" | "tonight_call" | "announce";
export type Operator = { operator_callsign: string; operator_name: string };
export type Roster = { netDate: string; primary?: Operator; backup?: Operator };
export type Announcement = { kind: Kind; target: Target; content: string };

export interface AnnounceEnv {
  DB: D1Database;
  TRYPOST_URL?: string;                  // var: e.g. https://post.joshuacarmack.com
  TRYPOST_API_KEY?: string;              // secret: without it nothing is posted
  TRYPOST_FACEBOOK_ACCOUNT_ID?: string;  // var: empty turns Facebook off
  TRYPOST_DISCORD_ACCOUNT_ID?: string;   // var: empty turns Discord off
  TRYPOST_DISCORD_CHANNEL_ID?: string;   // var: channel for the posts
  NET_TIME?: string;                     // var: "8:30 PM"
  NET_FREQUENCY?: string;                // var: "146.970 MHz (-), PL 123.0"
}

const TIME_ZONE = "America/New_York";
const CALL_DAYS_BEFORE = 3;
const CALL_HOUR = 12;
const DAY_BEFORE_HOUR = 10;
const NET_DAY_HOUR = 15;
const NET_DAY_LAST_HOUR = 19; // the 7 o'clock run is the last one before the net
const SITE = "https://nets.w4trc.org";
const SCRIPT_URL = "https://w4trc.org/files/KARC-Net-Script.pdf";

/** The date and hour in Kingsport. */
export function localNow(now: Date) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: TIME_ZONE, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", hourCycle: "h23",
  }).formatToParts(now);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "";
  return { date: `${get("year")}-${get("month")}-${get("day")}`, hour: Number(get("hour")) };
}

function daysBetween(fromIso: string, toIso: string) {
  return Math.round((Date.parse(`${toIso}T00:00:00Z`) - Date.parse(`${fromIso}T00:00:00Z`)) / 86_400_000);
}

function longDate(isoDate: string) {
  return new Intl.DateTimeFormat("en-US", { weekday: "long", month: "long", day: "numeric", timeZone: "UTC" })
    .format(new Date(`${isoDate}T00:00:00Z`));
}

/** What to send now for one net. `sent` holds "kind:target" for posts already made. */
export function dueAnnouncements(env: AnnounceEnv, roster: Roster, now: Date, sent: Set<string>): Announcement[] {
  const { date, hour } = localNow(now);
  const days = daysBetween(date, roster.netDate);
  const due: Announcement[] = [];
  const add = (kind: Kind, target: Target) => {
    if (!sent.has(`${kind}:${target}`)) due.push({ kind, target, content: announcementText(env, kind, target, roster, days === 0) });
  };

  if (days === CALL_DAYS_BEFORE && hour >= CALL_HOUR) {
    if (!roster.primary) add("call", "discord");
  } else if (days === 1 && hour >= DAY_BEFORE_HOUR) {
    if (roster.primary) { add("announce", "facebook"); add("announce", "discord"); }
    else add("last_call", "discord");
  } else if (days === 0 && hour >= NET_DAY_HOUR && hour <= NET_DAY_LAST_HOUR) {
    add("announce", "facebook");
    add(roster.primary ? "announce" : "tonight_call", "discord");
  }
  return due;
}

export function announcementText(env: AnnounceEnv, kind: Kind, target: Target, roster: Roster, tonight: boolean) {
  const time = env.NET_TIME || "8:30 PM";
  const frequency = env.NET_FREQUENCY || "146.970 MHz (-), PL 123.0";
  const day = longDate(roster.netDate);
  const { primary, backup } = roster;

  if (kind === "announce") {
    // Facebook gets callsigns only; Discord is the club's own server, so names too.
    const who = (o: Operator) => target === "discord" ? `${o.operator_callsign} (${o.operator_name})` : o.operator_callsign;
    return [
      `📻 ${tonight ? "Tonight" : "Tomorrow"}: the W4TRC net, ${day} at ${time}`,
      "",
      `Join us on ${frequency}.`,
      ...(primary ? [`Net control: ${who(primary)}${backup ? `, with ${who(backup)} as backup` : ""}`] : []),
      "",
      "All licensed amateurs are welcome to check in.",
      `Follow along: ${SITE}/watch`,
    ].join("\n");
  }

  const headline = {
    call: `📻 Net control needed for ${day}`,
    last_call: `📻 Last call: we still need net control for tomorrow, ${day}`,
    tonight_call: `📻 We still need net control for tonight's net at ${time}`,
  }[kind];
  return [
    headline,
    "",
    `Nobody has signed up to run the net yet. It's at ${time} on ${frequency}.`,
    ...(backup ? [`${backup.operator_callsign} is signed up as backup.`] : []),
    `Never done it before? The script walks you through it: ${SCRIPT_URL}`,
    "",
    `Take the net: ${SITE}/signup/new?net_date=${roster.netDate}&role=primary`,
  ].join("\n");
}

function configured(env: AnnounceEnv, target: Target) {
  if (!env.TRYPOST_URL || !env.TRYPOST_API_KEY) return false;
  return target === "facebook"
    ? !!env.TRYPOST_FACEBOOK_ACCOUNT_ID
    : !!env.TRYPOST_DISCORD_ACCOUNT_ID && !!env.TRYPOST_DISCORD_CHANNEL_ID;
}

type SendResult = { outcome: "sent"; id: string | null } | { outcome: "retry" | "unknown"; error: string };

async function sendToTryPost(env: AnnounceEnv, a: Announcement): Promise<SendResult> {
  const destination = a.target === "facebook"
    ? { social_account_id: env.TRYPOST_FACEBOOK_ACCOUNT_ID, content_type: "facebook_post" }
    : { social_account_id: env.TRYPOST_DISCORD_ACCOUNT_ID, content_type: "discord_message", meta: { channel_id: env.TRYPOST_DISCORD_CHANNEL_ID } };
  let res: Response;
  try {
    res = await fetch(`${env.TRYPOST_URL!.replace(/\/+$/, "")}/api/posts`, {
      method: "POST",
      headers: { authorization: `Bearer ${env.TRYPOST_API_KEY}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ ...destination, content: a.content, status: "publishing" }),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (err) {
    // A timeout may still have created the post; any other failure never got there.
    const timedOut = err instanceof Error && err.name === "TimeoutError";
    return { outcome: timedOut ? "unknown" : "retry", error: String(err) };
  }
  if (res.ok) {
    const body = await res.json<any>().catch(() => null);
    return { outcome: "sent", id: body?.id ?? body?.data?.id ?? null };
  }
  const error = `TryPost answered ${res.status}: ${(await res.text().catch(() => "")).slice(0, 300)}`;
  // Refused, or TryPost was unreachable behind its proxy: safe to try again next hour.
  const safeToRetry = res.status < 500 || [502, 503, 521, 522, 523].includes(res.status);
  return { outcome: safeToRetry ? "retry" : "unknown", error };
}

/** Sends what is due. Returns problems for the caller to report; one failed post doesn't stop the others. */
export async function runAnnouncements(env: AnnounceEnv, roster: Roster, now: Date) {
  const { results } = await env.DB.prepare(`SELECT kind, target FROM net_announcements WHERE net_date = ?1`)
    .bind(roster.netDate).all<{ kind: string; target: string }>();
  const sent = new Set((results ?? []).map((r) => `${r.kind}:${r.target}`));
  const due = dueAnnouncements(env, roster, now, sent).filter((a) => configured(env, a.target));
  const errors: string[] = [];
  let posted = 0;

  for (const a of due) {
    // Claim it first: if another run already has it, leave it alone.
    const claim = await env.DB.prepare(
      `INSERT INTO net_announcements (net_date, kind, target, content) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT (net_date, kind, target) DO NOTHING RETURNING id`
    ).bind(roster.netDate, a.kind, a.target, a.content).first<{ id: number }>();
    if (!claim) continue;

    const result = await sendToTryPost(env, a);
    if (result.outcome === "sent") {
      posted++;
      await env.DB.prepare(`UPDATE net_announcements SET status = 'sent', trypost_id = ?2 WHERE id = ?1`).bind(claim.id, result.id).run();
      continue;
    }
    errors.push(`${a.kind} to ${a.target} for ${roster.netDate}: ${result.error}`);
    if (result.outcome === "retry") await env.DB.prepare(`DELETE FROM net_announcements WHERE id = ?1`).bind(claim.id).run();
    else await env.DB.prepare(`UPDATE net_announcements SET status = 'unknown' WHERE id = ?1`).bind(claim.id).run();
  }
  return { posted, errors };
}
