// src/live.ts
//
// Live check-in logger: net control keeps this page open during the net.
//   GET  /live                 the logger page (state autosaves in the browser)
//   GET  /api/callsign?calls=  name lookups for up to 10 callsigns (see lookup.ts)
//   GET  /api/live/defaults    who is signed up as net control / backup for a date
//   POST /live/submit          saves the net to `nets` and each check-in to `net_checkins`

import { isNetDate } from "./dates";
import { lookupCallsigns, normalizeLookupCallsign, tidyName, type LookupEnv } from "./lookup";

export type LiveCheckin = {
  callsign: string;
  name: string | null;
  source: string;
  is_member: boolean;
  echolink: boolean;
  in_at: string | null;
  out_at: string | null;
  checkin_type: CheckinType;
  notes: string | null;
};

/** What a caller said when checking in: "in and out" / "no traffic", "comment", or "announcement". */
export type CheckinType = "in_out" | "comment" | "announcement";
export const CHECKIN_TYPES: CheckinType[] = ["in_out", "comment", "announcement"];
export const CHECKIN_TYPE_LABEL: Record<CheckinType, string> = { in_out: "In & out", comment: "Comment", announcement: "Announcement" };

export type LiveSubmission = {
  uid: string;
  net_date: string;
  start_time: string | null;
  end_time: string | null;
  net_control_callsign: string;
  net_control_name: string;
  backup_control_callsign: string | null;
  backup_control_name: string | null;
  comments: string;
  checkins: LiveCheckin[];
};

const SOURCES = ["member", "local_ham", "hamdb", "qrz", "callook", "manual", "not_found"];
export const MAX_CHECKINS = 300;

function str(v: unknown, max = 200): string | null {
  if (typeof v !== "string") return null;
  const s = v.trim().replace(/\s+/g, " ");
  return s ? s.slice(0, max) : null;
}

function isoOrNull(v: unknown): string | null {
  if (typeof v !== "string" || !v.trim()) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/** Validate and normalize the JSON body from the live page. Returns an error message or the submission. */
export function parseLiveSubmission(body: any): { error: string } | { value: LiveSubmission } {
  if (!body || typeof body !== "object") return { error: "Invalid request" };

  const uid = str(body.uid, 64);
  if (!uid || !/^[A-Za-z0-9-]{8,64}$/.test(uid)) return { error: "Missing submission id; reload the page" };

  const net_date = str(body.net_date, 10);
  if (!isNetDate(net_date)) return { error: "Net date is required" };

  const ncCall = normalizeLookupCallsign(str(body.net_control_callsign) ?? "");
  const ncName = str(body.net_control_name);
  if (!ncCall) return { error: "Net control callsign is required" };
  if (!ncName) return { error: "Net control name is required" };

  const bkRaw = str(body.backup_control_callsign);
  const bkCall = bkRaw ? normalizeLookupCallsign(bkRaw) : null;
  if (bkRaw && !bkCall) return { error: "Backup net control callsign is not valid" };

  const start_time = isoOrNull(body.start_time);
  const end_time = isoOrNull(body.end_time);
  if (start_time && end_time && end_time < start_time) return { error: "Net end time is before the start time" };

  const rawList = Array.isArray(body.checkins) ? body.checkins : [];
  if (rawList.length > MAX_CHECKINS) return { error: `Too many check-ins (limit ${MAX_CHECKINS})` };

  const seen = new Set<string>();
  const checkins: LiveCheckin[] = [];
  for (const c of rawList) {
    const callsign = normalizeLookupCallsign(str(c?.callsign) ?? "");
    if (!callsign || seen.has(callsign)) continue;
    seen.add(callsign);
    const source = SOURCES.includes(c?.source) ? c.source : "manual";
    checkins.push({
      callsign,
      name: tidyName(str(c?.name)),
      source,
      is_member: source === "member" && !!c?.is_member,
      echolink: !!c?.echolink,
      in_at: isoOrNull(c?.in_at),
      out_at: isoOrNull(c?.out_at),
      checkin_type: CHECKIN_TYPES.includes(c?.checkin_type) ? c.checkin_type : "in_out",
      notes: str(c?.notes, 500),
    });
  }

  return {
    value: {
      uid,
      net_date,
      start_time,
      end_time,
      net_control_callsign: ncCall,
      net_control_name: ncName,
      backup_control_callsign: bkCall,
      backup_control_name: bkCall ? str(body.backup_control_name) : null,
      comments: typeof body.comments === "string" ? body.comments.trim().slice(0, 5000) : "",
      checkins,
    },
  };
}

/** The plain-text list kept in nets.check_ins_list, so /view, the email and /api/nets keep working. */
export function checkinsListText(checkins: LiveCheckin[]) {
  return checkins
    .map((c) => {
      const tags = [c.echolink ? "EchoLink" : "", c.checkin_type !== "in_out" ? CHECKIN_TYPE_LABEL[c.checkin_type].toLowerCase() : ""].filter(Boolean);
      return [c.callsign, c.name ?? "", tags.length ? `(${tags.join(", ")})` : ""].filter(Boolean).join(" ");
    })
    .join("\n");
}

type SavedNet = { id: number | null; duplicate: boolean; changed: boolean };

function checkinInserts(db: D1Database, s: LiveSubmission) {
  return s.checkins.map((c, i) => db.prepare(
    `INSERT INTO net_checkins (net_id, position, callsign, name, lookup_source, is_member, via_echolink,
                               checked_in_at, checked_out_at, checkin_type, notes)
     VALUES ((SELECT id FROM nets WHERE submission_uid = ?1), ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
  ).bind(s.uid, i + 1, c.callsign, c.name, c.source, c.is_member ? 1 : 0, c.echolink ? 1 : 0, c.in_at, c.out_at, c.checkin_type, c.notes));
}

/**
 * Submit pressed again for a net that is already saved. Net control may never have seen the first answer and
 * kept logging, so what they send now replaces what was stored. `changed` is false for a plain double tap.
 */
async function updateLiveNet(db: D1Database, s: LiveSubmission): Promise<SavedNet | null> {
  const net = await db.prepare(`SELECT * FROM nets WHERE submission_uid = ?1`).bind(s.uid).first<Record<string, any>>();
  if (!net) return null;
  const { results } = await db.prepare(`SELECT * FROM net_checkins WHERE net_id = ?1 ORDER BY position`).bind(net.id).all<Record<string, any>>();

  const before = JSON.stringify([
    net.net_date, net.net_control_callsign, net.net_control_name, net.start_time, net.end_time,
    net.backup_control_callsign, net.backup_control_name, net.comments,
    results.map((c) => [c.callsign, c.name, !!c.via_echolink, c.checkin_type, c.notes]),
  ]);
  const after = JSON.stringify([
    s.net_date, s.net_control_callsign, s.net_control_name, s.start_time, s.end_time,
    s.backup_control_callsign, s.backup_control_name, s.comments,
    s.checkins.map((c) => [c.callsign, c.name, c.echolink, c.checkin_type, c.notes]),
  ]);
  if (before === after) return { id: net.id, duplicate: true, changed: false };

  await db.batch([
    db.prepare(
      `UPDATE nets SET net_date = ?2, net_control_callsign = ?3, net_control_name = ?4, check_ins_count = ?5, check_ins_list = ?6,
                       comments = ?7, start_time = ?8, end_time = ?9, backup_control_callsign = ?10, backup_control_name = ?11
       WHERE submission_uid = ?1`
    ).bind(
      s.uid, s.net_date, s.net_control_callsign, s.net_control_name, s.checkins.length, checkinsListText(s.checkins),
      s.comments, s.start_time, s.end_time, s.backup_control_callsign, s.backup_control_name
    ),
    db.prepare(`DELETE FROM net_checkins WHERE net_id = ?1`).bind(net.id),
    ...checkinInserts(db, s),
  ]);
  return { id: net.id, duplicate: true, changed: true };
}

/** Save the net and its check-ins in one transaction. Sending the same net again updates it instead of adding a second one. */
export async function saveLiveNet(db: D1Database, s: LiveSubmission): Promise<SavedNet> {
  const existing = await updateLiveNet(db, s);
  if (existing) return existing;

  try {
    await db.batch([
      db.prepare(
        `INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list, comments,
                           start_time, end_time, backup_control_callsign, backup_control_name, submission_uid)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
      ).bind(
        s.net_date, s.net_control_callsign, s.net_control_name, s.checkins.length, checkinsListText(s.checkins), s.comments,
        s.start_time, s.end_time, s.backup_control_callsign, s.backup_control_name, s.uid
      ),
      ...checkinInserts(db, s),
    ]);
  } catch (err) {
    // Two saves of one net at the same moment: the other one got in first
    const other = await updateLiveNet(db, s);
    if (other) return other;
    throw err;
  }

  const row = await db.prepare(`SELECT id FROM nets WHERE submission_uid = ?1`).bind(s.uid).first<{ id: number }>();
  return { id: row?.id ?? null, duplicate: false, changed: true };
}

export async function handleCallsignLookup(request: Request, env: LookupEnv & { LOOKUP_LIMIT?: RateLimit }) {
  // Net control works without a login, so this is open to anyone; the limit keeps it from being used to list the members
  if (env.LOOKUP_LIMIT) {
    const { success } = await env.LOOKUP_LIMIT.limit({ key: request.headers.get("CF-Connecting-IP") ?? "unknown" });
    if (!success) return json({ results: [], error: "Too many lookups; wait a minute" }, 429);
  }
  const url = new URL(request.url);
  const calls = (url.searchParams.get("calls") ?? "").split(/[\s,;]+/).filter(Boolean);
  const results = await lookupCallsigns(env, calls);
  return new Response(JSON.stringify({ results }), {
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

export function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/* ---------- page ---------- */

export const LIVE_STYLES = `
  /* Live page header: eyebrow, title, and the on-air indicator */
  .live-hero { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; padding-bottom: 18px; border-bottom: 1px solid var(--border); }
  .live-hero p.muted { max-width: 60ch; margin: 0; }
  .eyebrow { color: var(--amber); font-size: .76rem; font-weight: 700; letter-spacing: .2em; text-transform: uppercase; margin-bottom: 6px; }
  .onair { display:flex; align-items:center; gap:10px; padding: 10px 16px; border-radius: 999px; border: 1px solid var(--border-strong);
           background: rgba(255,255,255,.03); color: var(--muted); font-weight: 700; letter-spacing: .08em; text-transform: uppercase; font-size: .82rem; white-space: nowrap; }
  .onair .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--faint); }
  .onair .clock { font-family: var(--mono); letter-spacing: 0; font-size: 1rem; color: var(--text); text-transform: none; }
  .onair.live { border-color: rgba(239,68,68,.55); background: rgba(239,68,68,.12); color: #fecaca; box-shadow: 0 0 24px -6px rgba(239,68,68,.6); }
  .onair.live .dot { background: #ef4444; box-shadow: 0 0 0 0 rgba(239,68,68,.7); animation: onair 1.6s infinite; }
  .onair.closed { border-color: rgba(245,165,36,.4); color: var(--amber-soft); }
  .onair.closed .dot { background: var(--amber); }
  @keyframes onair { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,.7); } 70% { box-shadow: 0 0 0 10px rgba(239,68,68,0); } 100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); } }
  @media (prefers-reduced-motion: reduce) { .onair.live .dot { animation: none; } }

  /* Numbered sections */
  .sec { padding-top: 22px; }
  .sec + .sec { margin-top: 6px; }
  .sec-h { display:flex; align-items:center; gap:10px; margin: 0 0 4px; font-size: 1.1rem; font-weight: 600; color: var(--text); }
  .sec-h span { display:inline-grid; place-items:center; width: 26px; height: 26px; border-radius: 8px; font-size: .85rem;
                background: rgba(245,165,36,.14); color: var(--amber); border: 1px solid rgba(245,165,36,.35); font-family: var(--mono); }
  .grid-3 { display:grid; gap:14px; grid-template-columns: 1fr; }
  @media (min-width: 900px) { .grid-3 { grid-template-columns: 1fr 1fr 1fr; } }
  .timebox { display:flex; gap:8px; align-items:center; }
  .timebox input { flex:1; }
  .timebox .btn, .entry .btn { margin-top:0; white-space:nowrap; }
  .entry { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-top:12px; padding:14px; border:1px solid rgba(245,165,36,.45); border-radius:16px;
           background: linear-gradient(180deg, rgba(245,165,36,.08), rgba(245,165,36,.02)), var(--panel-2); box-shadow: 0 0 0 4px rgba(245,165,36,.05), 0 18px 36px -18px rgba(245,165,36,.35); }
  .entry input[type=text] { flex:1; min-width:180px; font-family: var(--mono); font-weight:700; font-size:1.4rem; text-transform:uppercase; letter-spacing:.06em; }
  .chk { display:inline-flex; align-items:center; gap:6px; font-weight:600; margin:0; white-space:nowrap; }
  .chk input { width:auto; transform:scale(1.25); }
  .stats { display:grid; grid-template-columns: repeat(5, 1fr); gap:10px; margin-top:14px; }
  .stat { background: rgba(255,255,255,.025); border:1px solid var(--border); border-radius:14px; padding:10px 14px; color:var(--muted); font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; font-weight:600; }
  .stat strong { display:block; color:var(--text); font-family: var(--display); font-size:1.9rem; line-height:1.1; letter-spacing:0; }
  .stat.s-in strong { color: var(--amber); }
  .stat.s-cm strong { color: #fde68a; }
  .stat.s-an strong { color: #c4b5fd; }
  #checkins td { vertical-align:middle; }
  #checkins input.name, #checkins input.note { padding:6px 8px; border-radius:8px; }
  #checkins tr.out td { opacity:.55; }
  #checkins tbody tr:hover td { background: rgba(255,255,255,.02); }
  #checkins tr.flash { outline:2px solid var(--amber); }
  .call { font-family: var(--mono); font-weight:700; font-size:1.05rem; letter-spacing:.03em; color:#fff; }
  .c-pos { color: var(--faint); font-family: var(--mono); }
  .badge { display:inline-block; font-size:.75rem; padding:2px 8px; border-radius:999px; border:1px solid var(--border); color:var(--muted); white-space:nowrap; }
  .badge.member { background:#123a24; border-color:#1d5d36; color:#bff3cf; }
  .badge.local_ham { background:rgba(59,130,246,.14); border-color:rgba(59,130,246,.45); color:#bfdbfe; }
  .badge.not_found { background:#3a2412; border-color:#7a4a1d; color:#ffd9b0; }
  .t { color:var(--muted); font-size:.8rem; display:block; }
  .x { background:transparent; border:1px solid var(--border); color:var(--muted); border-radius:8px; padding:4px 9px; cursor:pointer; }
  .x:hover { color:#fecaca; border-color: rgba(239,68,68,.5); }
  .table-wrap { overflow-x:auto; }
  .tog .lbl, .pos-m { display:none; }
  /* In & out / Comment / Announcement: one choice per caller */
  .seg { display:inline-flex; border:1px solid var(--border-strong); border-radius:12px; overflow:hidden; background: rgba(5,8,15,.5); }
  .seg button { background:transparent; border:0; border-right:1px solid var(--border); color:var(--muted); font:inherit; font-weight:700; padding:7px 10px; cursor:pointer; white-space:nowrap; transition: background .12s, color .12s; }
  .seg button:hover { color: var(--text); }
  .seg button:last-child { border-right:0; }
  .seg button.on { box-shadow: inset 0 -3px 0 currentColor; } /* a bar as well as a color */
  .seg button.on[data-type="in_out"] { background:#14532d; color:#bbf7d0; }
  .seg button.on[data-type="comment"] { background:#78350f; color:#fde68a; }
  .seg button.on[data-type="announcement"] { background:#4c1d95; color:#ddd6fe; }
  .goback { margin-top:12px; padding:12px 14px; border:1px solid rgba(245,165,36,.45); background: linear-gradient(90deg, rgba(245,165,36,.16), rgba(245,165,36,.04)); border-radius:14px; color:#fde68a; }
  .goback button { background: rgba(0,0,0,.2); border:1px solid rgba(245,165,36,.5); color:#fde68a; border-radius:999px; padding:4px 12px; margin:2px 4px 2px 0; font-family: var(--mono); font-weight:700; cursor:pointer; }
  .goback button.done { opacity:.5; text-decoration:line-through; }
  input, textarea { font-size:16px; } /* 16px or more stops iOS Safari zooming in on focus */

  /* Phones: each check-in becomes a card with big toggles, and the callsign bar stays on screen */
  @media (max-width: 700px) {
    .wrap { padding: 0 10px 40px; }
    .card { padding: 16px; border-radius: 16px; }
    h1 { font-size: 1.6rem; }
    .live-hero { padding-bottom: 14px; }
    .onair { width: 100%; justify-content: center; }
    .sec { padding-top: 18px; }
    .entry { position: sticky; top: 0; z-index: 5; margin: 12px -6px 0; padding: 10px; background: #111827; box-shadow: 0 10px 24px rgba(0,0,0,.6); }
    .entry input[type=text] { flex: 1 1 100%; min-width: 0; font-size: 1.25rem; padding: 12px; }
    .entry .chk { flex: 1; justify-content: center; min-height: 48px; border: 1px solid var(--border); border-radius: 12px; }
    .entry .btn { flex: 1; min-height: 48px; font-size: 1rem; }
    .stats { grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 4px; }
    .stat { text-align: center; padding: 8px 0; font-size: .68rem; letter-spacing: 0; text-transform: none; overflow: hidden; }
    .stat strong { font-size: 1.4rem; }
    .table-wrap { overflow: visible; }
    #checkins, #checkins tbody { display: block; }
    #checkins thead { display: none; }
    #checkins tr {
      display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px;
      grid-template-areas: "call call src x" "name name name name" "type type type type" "el notes notes notes";
      padding: 12px; margin-bottom: 10px; border: 1px solid var(--border); border-radius: 14px; background: var(--panel-2);
    }
    #checkins tr.out td { opacity: 1; }
    #checkins tr.out { opacity: .65; }
    #checkins td { display: block; padding: 0; border: 0; min-width: 0; }
    #checkins td[colspan] { grid-column: 1 / -1; }
    .c-pos { display: none !important; }
    .pos-m { display: inline; color: var(--muted); font-weight: 400; }
    .c-call { grid-area: call; align-self: center; font-size: 1.2rem; white-space: nowrap; }
    .c-src { grid-area: src; align-self: center; justify-self: center; }
    .c-x { grid-area: x; justify-self: end; }
    .c-name { grid-area: name; }
    .c-el { grid-area: el; } .c-type { grid-area: type; }
    .c-notes { grid-area: notes; }
    #checkins input.name, #checkins input.note { width: 100%; padding: 10px 12px; }
    .x { width: 44px; height: 44px; font-size: 1.3rem; }
    .tog { display: flex; flex-direction: column; justify-content: center; align-items: center; gap: 2px; width: 100%; min-height: 56px;
           border: 1px solid var(--border); border-radius: 12px; background: var(--panel); cursor: pointer; text-align: center; }
    .tog input { position: absolute; opacity: 0; pointer-events: none; }
    .tog .lbl { display: block; font-size: 1rem; }
    .tog .lbl { font-size: .85rem; letter-spacing: -.01em; }
    .tog { padding: 0 2px; overflow: hidden; }
    .tog:has(input:checked) { background: #123a24; border-color: #1d5d36; color: #bff3cf; }
    .c-el .tog:has(input:checked) { background: #1d2a4d; border-color: #6a7fd0; color: #dbe3ff; }
    .seg { display: flex; width: 100%; }
    .seg button { flex: 1; min-height: 52px; padding: 6px 4px; font-size: .95rem; }
    .entry .seg { flex: 1 1 100%; }
    .c-el .tog { min-height: 48px; }
    .tog:has(input:focus-visible) { outline: 2px solid #b0c4ff; }
    .row .btn { flex: 1 1 100%; text-align: center; min-height: 48px; }
  }
`;

export function renderLivePage(siteKey: string) {
  return `
    <div class="card live">
      <div class="live-hero">
        <div>
          <div class="eyebrow">Live net log</div>
          <h1>Net control</h1>
          <p class="muted">Keep this page open during the net. It saves in this browser as you go, so a reload loses nothing. Submit when the net is closed.</p>
        </div>
        <div class="onair" id="onair"><span class="dot"></span><span id="onair_label" role="status">Not started</span><span class="clock" id="onair_clock"></span></div>
      </div>
      <div class="share-live">
        <label class="chk"><input type="checkbox" id="share_live" checked /> Share on Follow live</label>
        <a href="/watch" target="_blank" rel="noopener">nets.w4trc.org/watch</a>
        <span id="share_status" role="status"></span>
      </div>

      <div id="msg" role="status" style="margin-top:14px;"></div>
      <div id="say" class="sr-only" role="status"></div>

      <section class="sec">
      <h2 class="sec-h"><span>1</span> The net</h2>
      <div class="grid-3">
        <div>
          <label for="net_date">Net Date *</label>
          <input id="net_date" type="date" required />
        </div>
        <div>
          <label for="start_time">Net Start</label>
          <div class="timebox"><input id="start_time" type="time" /><button class="btn" type="button" id="start_now">Start net</button></div>
        </div>
        <div>
          <label for="end_time">Net End</label>
          <div class="timebox"><input id="end_time" type="time" /><button class="btn btn-ghost" type="button" id="end_now">End net</button></div>
        </div>
      </div>
      </section>

      <section class="sec">
      <h2 class="sec-h"><span>2</span> Net control</h2>
      <div class="grid-2">
        <div>
          <label for="nc_call">Net Control Callsign *</label>
          <input id="nc_call" class="lookup-call" data-name="nc_name" placeholder="e.g., W4TRC" autocomplete="off" />
          <span class="t" id="nc_call_src"></span>
        </div>
        <div>
          <label for="nc_name">Net Control Name *</label>
          <input id="nc_name" placeholder="Filled in from the callsign" />
        </div>
        <div>
          <label for="bk_call">Backup Net Control Callsign</label>
          <input id="bk_call" class="lookup-call" data-name="bk_name" placeholder="optional" autocomplete="off" />
          <span class="t" id="bk_call_src"></span>
        </div>
        <div>
          <label for="bk_name">Backup Net Control Name</label>
          <input id="bk_name" placeholder="Filled in from the callsign" />
        </div>
      </div>
      </section>

      <section class="sec">
      <h2 class="sec-h"><span>3</span> Check-ins</h2>
      <form class="entry" id="entry" autocomplete="off">
        <input type="text" id="new_call" placeholder="Callsign, then Enter" aria-label="Callsign checking in" autocapitalize="characters" spellcheck="false" />
        <div class="seg" id="new_type" role="group" aria-label="What they said">
          <button type="button" data-type="in_out" class="on" aria-pressed="true">In &amp; out</button><button type="button" data-type="comment" aria-pressed="false">Comment</button><button type="button" data-type="announcement" aria-pressed="false">Announcement</button>
        </div>
        <label class="chk"><input type="checkbox" id="new_echolink" /> EchoLink</label>
        <button class="btn" type="submit">Check in</button>
      </form>

      <div class="stats" id="stats"></div>
      <div id="goback"></div>

      <div class="table-wrap">
        <table id="checkins">
          <thead><tr><th>#</th><th>Callsign</th><th>Name</th><th>Found in</th><th>EchoLink</th><th>Said</th><th>Notes</th><th><span class="sr-only">Remove</span></th></tr></thead>
          <tbody></tbody>
        </table>
      </div>
      </section>

      <section class="sec">
      <h2 class="sec-h"><span>4</span> Wrap up</h2>

      <label for="comments">Comments</label>
      <textarea id="comments" rows="4" placeholder="Traffic, announcements, anything notable..."></textarea>

      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
      <div class="cf-turnstile" data-sitekey="${siteKey.replace(/[^A-Za-z0-9_-]/g, "")}" data-theme="dark" style="margin-top:14px;"></div>

      <p class="row">
        <button class="btn" type="button" id="submit">Submit net log</button>
        <button class="btn btn-ghost" type="button" id="reset">Clear and start a new net</button>
      </p>
      <p class="muted" style="margin-top:10px;">Names come from the KARC membership list first, then the FCC databases. Fix any name by typing over it. Pick In &amp; out, Comment or Announcement before pressing Check in (or tap it on the row later). Comments and announcements collect in the Go back to list; tap a call there to cross it off.</p>
      </section>
    </div>
    <script>${LIVE_SCRIPT}</script>
  `;
}

// Client script. Kept free of backticks and template placeholders because it sits inside a template literal.
const LIVE_SCRIPT = String.raw`
(function () {
  var KEY = 'w4trc-live-net-v1';
  var $ = function (id) { return document.getElementById(id); };
  var SOURCE_LABEL = { member: 'Member', local_ham: 'Local ham', hamdb: 'HamDB', qrz: 'QRZ', callook: 'FCC (callook)', manual: 'Typed in', not_found: 'Not found', pending: 'Looking up...' };

  function today() {
    var d = new Date();
    return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  }
  function nowHM() {
    var d = new Date();
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }
  function toIso(date, hm) {
    if (!date || !hm) return null;
    var d = new Date(date + 'T' + hm);
    return isNaN(d.getTime()) ? null : d.toISOString();
  }
  // A net that runs past midnight ends on the next day
  function endIso() {
    var start = toIso(state.net_date, state.start_hm), end = toIso(state.net_date, state.end_hm);
    if (start && end && end < start) end = new Date(Date.parse(end) + 86400000).toISOString();
    return end;
  }
  function uid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 12);
  }
  // The key that lets only this browser update the net on Follow live; made here so a lost answer can't lose it
  function claimKey() {
    if (!window.crypto || !crypto.getRandomValues) return '';
    return Array.prototype.map.call(crypto.getRandomValues(new Uint8Array(24)), function (x) { return x.toString(16).padStart(2, '0'); }).join('');
  }
  // Same rule as normalizeLookupCallsign in lookup.ts
  function normCall(raw) {
    var calls = String(raw || '').toUpperCase().split('/')
      .map(function (p) { return p.replace(/[^A-Z0-9]/g, ''); })
      .filter(function (p) { return p.length >= 3 && p.length <= 7 && /\d/.test(p) && /[A-Z]/.test(p); });
    return calls.length ? calls.reduce(function (a, b) { return b.length > a.length ? b : a; }) : null;
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c]; });
  }

  var state = load() || fresh();
  function fresh() {
    return { uid: uid(), share: true, live_key: '', claim_key: claimKey(), net_date: today(), start_hm: '', end_hm: '', nc_call: '', nc_name: '', nc_src: '', bk_call: '', bk_name: '', bk_src: '', comments: '', checkins: [] };
  }
  function load() {
    try { var s = JSON.parse(localStorage.getItem(KEY) || 'null'); return s && s.uid ? s : null; } catch (e) { return null; }
  }
  function store() {
    state.saved_at = Date.now();
    try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) {}
  }
  function save() { store(); schedulePush(); }

  /* ---- a log left over from an earlier day ---- */
  var oldLog = false;    // a log with check-ins or times that nobody touched for 12 hours
  var askingOld = false; // net control still has to say what to do with it
  function isEmptyLog() { return !state.checkins.length && !state.start_hm && !state.end_hm && !String(state.comments || '').trim(); }
  function dayOf(ms) { var d = new Date(ms); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
  // True when nothing was logged and the page was last used on another day: start over with today's date
  function isYesterdaysBlank() { return isEmptyLog() && (state.saved_at ? dayOf(state.saved_at) : state.net_date) < today(); }
  function isLeftOver() {
    return !isEmptyLog() && (state.saved_at ? Date.now() - state.saved_at > 12 * 3600000 : state.net_date < today());
  }
  if (isYesterdaysBlank()) state = fresh();
  else if (isLeftOver()) oldLog = askingOld = true;

  /* ---- Follow live page: send the log to /watch as it changes (see src/livenet.ts) ---- */
  var pushTimer = null, pushing = false, pushAgain = false, watchers = 0, shareNote = '';
  function wantsLive() { return !askingOld && state.share !== false && !!(state.start_hm || state.checkins.length); }
  function schedulePush(delay) {
    clearTimeout(pushTimer);
    pushTimer = setTimeout(pushNow, delay == null ? 400 : delay);
  }
  function shareStatus() {
    var el = $('share_status');
    if (!el) return;
    var text = shareNote;
    if (!text) {
      if (state.share === false) text = 'Not shared.';
      else if (!state.live_key) text = 'Goes live when you start the net or log the first check-in.';
      else text = 'Shared live' + (watchers ? ' · ' + watchers + (watchers === 1 ? ' person' : ' people') + ' following along' : '') + '.';
    }
    el.textContent = text;
  }
  function liveState() {
    return {
      net_date: state.net_date, start_time: toIso(state.net_date, state.start_hm), end_time: state.end_hm ? endIso() : null,
      net_control_callsign: normCall(state.nc_call) || '', net_control_name: state.nc_name,
      backup_control_callsign: normCall(state.bk_call) || '', backup_control_name: state.bk_name,
      checkins: state.checkins.map(function (c) {
        return { callsign: c.callsign, name: c.name, source: c.source, is_member: c.is_member, echolink: c.echolink, checkin_type: c.checkin_type || 'in_out', in_at: c.in_at, done: !!c.done };
      })
    };
  }
  // ended: tell followers this net is over (unshared, or cleared without submitting)
  function pushNow(ended) {
    var forUid = state.uid;
    if (askingOld) return Promise.resolve();
    var off = ended === true || !wantsLive();
    if (off && !state.live_key) { shareStatus(); return Promise.resolve(); }
    if (pushing && ended !== true) { pushAgain = true; return Promise.resolve(); }
    var body = { uid: state.uid, key: state.live_key || null, claim_key: state.claim_key || null, state: liveState(), ended: off };
    if (!body.key) {
      var tokenEl = document.querySelector('[name="cf-turnstile-response"]');
      body.turnstile = tokenEl ? tokenEl.value : null;
    }
    pushing = true;
    return fetch('/api/live/push', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().catch(function () { return { ok: false, error: 'Server error (' + r.status + ')' }; }); })
      .then(function (d) {
        if (state.uid !== forUid) return; // the form was cleared meanwhile
        if (d.ok) {
          shareNote = ''; watchers = d.watchers || 0;
          if (!state.live_key) {
            state.live_key = d.key; store();
            // That human check is used up; Submit needs a fresh one
            if (body.turnstile && window.turnstile) try { turnstile.reset(); } catch (e) {}
          }
        } else if (d.reason === 'needs_check') {
          state.live_key = ''; store(); // cleared after hours of quiet, so go live again from the start
          shareNote = 'Waiting for the human check below before going live...';
          if (body.turnstile && window.turnstile) try { turnstile.reset(); } catch (e) {}
          schedulePush(2500);
        } else if (d.reason === 'bad_key') {
          state.live_key = ''; store();
          shareNote = 'Follow live is being updated from another browser. This log still saves here.';
          schedulePush(60000);
        } else {
          shareNote = d.error || 'Could not reach the Follow live page.';
          if (d.reason === 'busy') schedulePush(60000);
        }
      })
      .catch(function () { if (body.turnstile && window.turnstile) try { turnstile.reset(); } catch (e) {} shareNote = 'Offline; the Follow live page will catch up when the connection is back.'; schedulePush(5000); })
      .then(function () {
        pushing = false; shareStatus();
        if (pushAgain) { pushAgain = false; schedulePush(); }
      });
  }
  // Keep the net claimed during quiet stretches and the follower count fresh
  setInterval(function () { if (state.live_key && wantsLive()) pushNow(); }, 60000);

  function message(kind, html) {
    $('msg').innerHTML = html ? '<div class="' + kind + '">' + html + '</div>' : '';
  }

  // For screen readers: things a sighted net control sees happen in the table
  function say(text) { $('say').textContent = text; }

  /* ---- lookups ---- */
  function lookup(calls) {
    // A lookup that hangs counts as not found; net control can type the name
    var stop = window.AbortController ? new AbortController() : null;
    var timer = setTimeout(function () { if (stop) stop.abort(); }, 15000);
    return fetch('/api/callsign?calls=' + encodeURIComponent(calls.join(',')), stop ? { signal: stop.signal } : {})
      .then(function (r) { return r.ok ? r.json() : { results: [] }; })
      .then(function (d) { return d.results || []; })
      .catch(function () { return []; })
      .then(function (res) { clearTimeout(timer); return res; });
  }

  function lookupOperator(field) {
    var call = normCall($(field + '_call').value);
    var nameEl = $(field + '_name');
    state[field + '_call'] = call || $(field + '_call').value.trim().toUpperCase();
    $(field + '_call').value = state[field + '_call'];
    save();
    if (!call) { $(field + '_call_src').textContent = ''; return; }
    $(field + '_call_src').textContent = 'Looking up...';
    lookup([call]).then(function (res) {
      var r = res[0];
      if (!r || $(field + '_call').value !== call) return;
      state[field + '_src'] = r.source;
      $(field + '_call_src').textContent = SOURCE_LABEL[r.source] || '';
      if (r.name && !nameEl.value.trim()) { nameEl.value = r.name; state[field + '_name'] = r.name; }
      save();
    });
  }

  /* ---- check-ins ---- */
  function findRow(call) {
    for (var i = 0; i < state.checkins.length; i++) if (state.checkins[i].callsign === call) return i;
    return -1;
  }

  var TYPE_LABEL = { in_out: 'In & out', comment: 'Comment', announcement: 'Announcement' };
  function typeSeg(type, i) {
    return '<div class="seg" role="group" aria-label="What ' + esc(state.checkins[i].callsign) + ' said">' + ['in_out', 'comment', 'announcement'].map(function (t) {
      return '<button type="button" data-act="type" data-type="' + t + '"' + ' data-i="' + i + '" aria-pressed="' + (t === type) + '"' + (t === type ? ' class="on"' : '') + '>' + esc(TYPE_LABEL[t]) + '</button>';
    }).join('') + '</div>';
  }

  function addCheckin(raw, echolink, type) {
    var call = normCall(raw);
    if (!call) { message('err', '<strong>' + esc(raw) + '</strong> does not look like a callsign.'); return false; }
    var i = findRow(call);
    if (i >= 0) {
      var c = state.checkins[i];
      c.in_at = c.in_at || new Date().toISOString();
      if (type && type !== 'in_out') { c.checkin_type = type; c.done = false; }
      if (echolink) c.echolink = true;
      message('ok', esc(call) + ' is already checked in (#' + (i + 1) + ').');
      save(); render(); flash(call);
      return true;
    }
    message('', '');
    var row = { callsign: call, name: '', source: 'pending', is_member: false, echolink: !!echolink, checkin_type: type || 'in_out', in_at: new Date().toISOString(), out_at: null, notes: '' };
    state.checkins.push(row);
    save(); render();
    say(call + ' checked in, number ' + state.checkins.length);
    return true;
  }

  // Look names up for rows already in the list, up to 10 at a time
  function lookupRows(calls) {
    if (calls.length > 10) { lookupRows(calls.slice(10)); calls = calls.slice(0, 10); }
    return lookup(calls).then(function (res) {
      calls.forEach(function (call) {
        var idx = findRow(call);
        if (idx < 0) return;
        var c = state.checkins[idx];
        var r = res.filter(function (x) { return x.callsign === call; })[0];
        if (r) {
          c.source = r.source === 'not_found' && c.name ? 'manual' : r.source; c.is_member = !!r.is_member;
          if (r.name && !c.name) c.name = r.name;
        } else if (c.source === 'pending') {
          c.source = c.name ? 'manual' : 'not_found';
        }
        paintRow(idx);
      });
      save(); renderStats();
    });
  }
  function pendingCalls() {
    return state.checkins.filter(function (c) { return c.source === 'pending'; }).map(function (c) { return c.callsign; });
  }

  function flash(call) {
    var tr = document.querySelector('tr[data-call="' + call + '"]');
    if (!tr) return;
    tr.classList.add('flash');
    tr.scrollIntoView({ block: 'nearest' });
    setTimeout(function () { tr.classList.remove('flash'); }, 1600);
  }

  function render() {
    var tbody = $('checkins').querySelector('tbody');
    if (!state.checkins.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">No check-ins yet. Type a callsign above and press Enter.</td></tr>';
    } else {
      tbody.innerHTML = state.checkins.map(function (c, i) {
        var src = c.source || 'not_found';
        var tog = function (act, label, on) {
          return '<label class="chk tog"><input type="checkbox" data-act="' + act + '" data-i="' + i + '"' + (on ? ' checked' : '') + ' aria-label="' + label + ' for ' + esc(c.callsign) + '" />' +
            '<span class="lbl">' + label + '</span></label>';
        };
        return '<tr data-call="' + esc(c.callsign) + '">' +
          '<td class="c-pos">' + (i + 1) + '</td>' +
          '<td class="c-call call"><span class="pos-m">' + (i + 1) + '.</span> ' + esc(c.callsign) + '</td>' +
          '<td class="c-name"><input class="name" data-i="' + i + '" value="' + esc(c.name) + '" placeholder="' + (src === 'pending' ? 'Looking up...' : 'Type a name') + '" aria-label="Name for ' + esc(c.callsign) + '" /></td>' +
          '<td class="c-src"><span class="badge ' + esc(src) + '">' + esc(SOURCE_LABEL[src] || src) + '</span></td>' +
          '<td class="c-el">' + tog('echolink', 'EchoLink', c.echolink) + '</td>' +
          '<td class="c-type">' + typeSeg(c.checkin_type || 'in_out', i) + '</td>' +
          '<td class="c-notes"><input class="note" data-i="' + i + '" value="' + esc(c.notes) + '" placeholder="Notes" aria-label="Notes for ' + esc(c.callsign) + '" /></td>' +
          '<td class="c-x"><button class="x" type="button" data-act="remove" data-i="' + i + '" title="Remove ' + esc(c.callsign) + '" aria-label="Remove ' + esc(c.callsign) + '">&times;</button></td>' +
        '</tr>';
      }).join('');
    }
    renderStats();
  }

  // Bring one row up to date without rebuilding the table, so whoever is typing in it keeps their place
  function paintRow(i) {
    var c = state.checkins[i], tr = $('checkins').querySelectorAll('tbody tr')[i];
    if (!c || !tr) return;
    var src = c.source || 'not_found';
    var name = tr.querySelector('input.name');
    if (name.value !== (c.name || '')) name.value = c.name || '';
    name.placeholder = src === 'pending' ? 'Looking up...' : 'Type a name';
    var badge = tr.querySelector('.badge');
    badge.className = 'badge ' + src;
    badge.textContent = SOURCE_LABEL[src] || src;
    tr.querySelector('[data-act="echolink"]').checked = !!c.echolink;
    Array.prototype.forEach.call(tr.querySelectorAll('[data-act="type"]'), function (b) {
      var on = b.getAttribute('data-type') === (c.checkin_type || 'in_out');
      b.classList.toggle('on', on); b.setAttribute('aria-pressed', on);
    });
  }

  function renderStats() {
    var inCount = 0, el = 0, members = 0, cm = 0, an = 0;
    state.checkins.forEach(function (c) {
      inCount++;
      if (c.checkin_type === 'comment') cm++;
      if (c.checkin_type === 'announcement') an++;
      if (c.echolink) el++;
      if (c.source === 'member') members++;
    });
    $('stats').innerHTML =
      '<div class="stat s-in"><strong>' + inCount + '</strong>Checked in</div>' +
      '<div class="stat"><strong>' + members + '</strong>Members</div>' +
      '<div class="stat"><strong>' + el + '</strong>EchoLink</div>' +
      '<div class="stat s-cm"><strong>' + cm + '</strong>Comments</div>' +
      '<div class="stat s-an"><strong>' + an + '</strong>Announce</div>';
    // Who to go back to at the end; tap a call to cross it off
    var back = state.checkins.filter(function (c) { return c.checkin_type === 'comment' || c.checkin_type === 'announcement'; });
    $('goback').innerHTML = back.length
      ? '<div class="goback"><strong>Go back to:</strong> ' + back.map(function (c) {
          return '<button type="button" data-goback="' + esc(c.callsign) + '"' + (c.done ? ' class="done"' : '') + ' aria-pressed="' + !!c.done + '" title="' + esc(TYPE_LABEL[c.checkin_type]) + '">' + esc(c.callsign) + (c.checkin_type === 'announcement' ? ' (announcement)' : '') + '</button>';
        }).join('') + '</div>'
      : '';
  }

  $('goback').addEventListener('click', function (e) {
    var call = e.target.getAttribute && e.target.getAttribute('data-goback');
    if (!call) return;
    var c = state.checkins[findRow(call)];
    if (!c) return;
    c.done = !c.done;
    save(); renderStats(); flash(call);
    var again = $('goback').querySelector('[data-goback="' + call + '"]');
    if (again) again.focus(); // the list was redrawn
  });

  $('checkins').addEventListener('change', function (e) {
    var t = e.target, i = Number(t.getAttribute('data-i'));
    var c = state.checkins[i];
    if (!c) return;
    var act = t.getAttribute('data-act');
    if (act === 'echolink') c.echolink = t.checked;
    else return;
    save(); renderStats();
  });
  $('checkins').addEventListener('input', function (e) {
    var t = e.target, i = Number(t.getAttribute('data-i'));
    var c = state.checkins[i];
    if (!c) return;
    if (t.classList.contains('name')) {
      c.name = t.value;
      if (c.source === 'not_found' || c.source === 'pending') { c.source = t.value.trim() ? 'manual' : c.source; paintRow(i); }
    } else if (t.classList.contains('note')) c.notes = t.value;
    save(); renderStats();
  });
  $('checkins').addEventListener('click', function (e) {
    var t = e.target;
    if (t.getAttribute('data-act') === 'type') {
      var row = state.checkins[Number(t.getAttribute('data-i'))];
      if (!row) return;
      row.checkin_type = t.getAttribute('data-type');
      row.done = false;
      save(); paintRow(Number(t.getAttribute('data-i'))); renderStats();
      return;
    }
    if (t.getAttribute('data-act') !== 'remove') return;
    var c = state.checkins[Number(t.getAttribute('data-i'))];
    if (!c) return;
    state.checkins.splice(Number(t.getAttribute('data-i')), 1);
    save(); render();
    message('ok', 'Removed ' + esc(c.callsign) + '.');
    var next = $('checkins').querySelectorAll('[data-act="remove"]')[Number(t.getAttribute('data-i'))];
    (next || $('new_call')).focus();
  });

  // What the next caller said; goes back to "In & out" after each check-in
  var newType = 'in_out';
  function setNewType(t) {
    newType = t;
    Array.prototype.forEach.call($('new_type').querySelectorAll('button'), function (b) {
      var on = b.getAttribute('data-type') === t;
      b.classList.toggle('on', on); b.setAttribute('aria-pressed', on);
    });
  }
  $('new_type').addEventListener('click', function (e) {
    var t = e.target.getAttribute && e.target.getAttribute('data-type');
    if (!t) return;
    setNewType(t);
    $('new_call').focus();
  });

  $('entry').addEventListener('submit', function (e) {
    e.preventDefault();
    var v = $('new_call').value.trim();
    if (!v) return;
    if (askingOld) { askAboutOldLog(); return; }
    // Several calls at once ("K4ABC KN4XYZ") are fine too
    var calls = v.split(/[\s,;]+/).filter(Boolean);
    var ok = true, known = {};
    state.checkins.forEach(function (c) { known[c.callsign] = true; });
    calls.forEach(function (c) { ok = addCheckin(c, $('new_echolink').checked, newType) && ok; });
    // One request for all of them
    var added = calls.map(normCall).filter(function (c, i, all) { return c && !known[c] && all.indexOf(c) === i; });
    if (added.length) lookupRows(added);
    if (ok) { $('new_call').value = ''; $('new_echolink').checked = false; setNewType('in_out'); }
    $('new_call').focus();
  });

  /* ---- header fields ---- */
  function bindField(id, key) {
    $(id).value = state[key] || '';
    $(id).addEventListener('input', function () { state[key] = $(id).value; save(); });
  }
  bindField('net_date', 'net_date');
  bindField('start_time', 'start_hm');
  bindField('end_time', 'end_hm');
  bindField('nc_name', 'nc_name');
  bindField('bk_name', 'bk_name');
  bindField('comments', 'comments');
  $('nc_call').value = state.nc_call || '';
  $('bk_call').value = state.bk_call || '';
  $('nc_call_src').textContent = SOURCE_LABEL[state.nc_src] || '';
  $('bk_call_src').textContent = SOURCE_LABEL[state.bk_src] || '';
  $('nc_call').addEventListener('change', function () { lookupOperator('nc'); });
  $('bk_call').addEventListener('change', function () { lookupOperator('bk'); });

  $('start_now').addEventListener('click', function () {
    if (askingOld) { askAboutOldLog(); return; }
    state.start_hm = nowHM(); $('start_time').value = state.start_hm; save();
    $('new_call').focus();
  });
  $('end_now').addEventListener('click', function () {
    state.end_hm = nowHM(); $('end_time').value = state.end_hm; save();
  });

  // Fill net control and backup from the signup schedule when this net has none yet
  function fillOperators() {
    if (state.nc_call || state.bk_call) return;
    var forDate = state.net_date;
    fetch('/api/live/defaults?date=' + encodeURIComponent(state.net_date))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d || state.net_date !== forDate || state.nc_call || state.bk_call) return;
        state.auto_nc = d.primary ? d.primary.callsign : ''; state.auto_bk = d.backup ? d.backup.callsign : '';
        if (d.primary) { $('nc_call').value = d.primary.callsign; if (!state.nc_name) { state.nc_name = d.primary.name; $('nc_name').value = d.primary.name; } lookupOperator('nc'); }
        if (d.backup) { $('bk_call').value = d.backup.callsign; if (!state.bk_name) { state.bk_name = d.backup.name; $('bk_name').value = d.backup.name; } lookupOperator('bk'); }
      })
      .catch(function () {});
  }
  fillOperators();
  // Another date has other people signed up, unless net control typed someone in
  $('net_date').addEventListener('change', function () {
    if (!state.net_date || (state.nc_call || '') !== (state.auto_nc || '') || (state.bk_call || '') !== (state.auto_bk || '')) return;
    ['nc_call', 'nc_name', 'nc_src', 'bk_call', 'bk_name', 'bk_src', 'auto_nc', 'auto_bk'].forEach(function (k) { state[k] = ''; });
    ['nc_call', 'nc_name', 'bk_call', 'bk_name'].forEach(function (id) { $(id).value = ''; });
    $('nc_call_src').textContent = ''; $('bk_call_src').textContent = '';
    save(); fillOperators();
  });

  /* ---- submit ---- */
  var submitting = false;
  $('submit').addEventListener('click', function () {
    if (submitting) return;
    state.nc_call = normCall($('nc_call').value) || '';
    state.bk_call = $('bk_call').value.trim() ? (normCall($('bk_call').value) || $('bk_call').value.trim()) : '';
    save();
    if (!state.nc_call || !state.nc_name.trim()) { message('err', '<strong>Net control callsign and name are required.</strong>'); $('nc_call').focus(); return; }
    if (!state.end_hm && !oldLog) { state.end_hm = nowHM(); $('end_time').value = state.end_hm; save(); }

    submitting = true;
    $('submit').disabled = true;
    $('submit').textContent = 'Saving...';
    // Give names still being looked up a few seconds, then save without them
    var waited = 0;
    (function whenReady() {
      if (pendingCalls().length && waited < 5000) { waited += 250; setTimeout(whenReady, 250); return; }
      sendLog();
    })();
  });

  function sendLog() {
    var tokenEl = document.querySelector('[name="cf-turnstile-response"]');
    var payload = {
      uid: state.uid,
      net_date: state.net_date,
      start_time: toIso(state.net_date, state.start_hm),
      end_time: endIso(),
      net_control_callsign: state.nc_call,
      net_control_name: state.nc_name,
      backup_control_callsign: state.bk_call || null,
      backup_control_name: state.bk_name || null,
      comments: state.comments || '',
      checkins: state.checkins.map(function (c) {
        return { callsign: c.callsign, name: c.name, source: c.source === 'pending' ? 'not_found' : c.source, is_member: c.is_member, echolink: c.echolink, in_at: c.in_at, out_at: null, checkin_type: c.checkin_type || 'in_out', notes: c.notes };
      }),
      turnstile: tokenEl ? tokenEl.value : null
    };
    fetch('/live/submit', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) })
      .then(function (r) { return r.json().catch(function () { return { ok: false, error: 'Server error (' + r.status + ')' }; }); })
      .then(function (d) {
        if (!d.ok) throw new Error(d.error || 'Could not save');
        localStorage.removeItem(KEY);
        var kept = state;
        state = fresh();
        shareNote = ''; watchers = 0; oldLog = askingOld = false;
        message(d.mailed === false ? 'err' : 'ok', '<strong>Saved!</strong> ' + d.check_ins_count + ' check-ins for ' + esc(kept.net_date) + ' are in the net log. <a href="/view">View history</a>' + (d.id ? ' &middot; <a href="/net/' + d.id + '">This net</a>' : '') + '. The form is clear for the next net.' + (d.mailed === false ? ' <strong>The report email didn\'t go out.</strong> The net is saved, so don\'t send it again. Please let netcontrol@w4trc.org know.' : ''));
        resetForm();
      })
      .catch(function (err) {
        message('err', '<strong>Not saved.</strong> ' + esc(err.message) + '. Your log is still here; try Submit again.');
        if (window.turnstile) try { turnstile.reset(); } catch (e) {}
      })
      .then(function () { submitting = false; $('submit').disabled = false; $('submit').textContent = 'Submit net log'; });
  }

  // This log open in two tabs: take over what the other tab saved, so neither overwrites the other
  function adopt(next) {
    if (submitting || !next || !next.uid || !Array.isArray(next.checkins) || (next.saved_at || 0) <= (state.saved_at || 0)) return;
    state = next; oldLog = askingOld = false;
    var fields = { net_date: 'net_date', start_time: 'start_hm', end_time: 'end_hm', nc_call: 'nc_call', nc_name: 'nc_name', bk_call: 'bk_call', bk_name: 'bk_name', comments: 'comments' };
    Object.keys(fields).forEach(function (id) { if ($(id).value !== (state[fields[id]] || '')) $(id).value = state[fields[id]] || ''; });
    $('nc_call_src').textContent = SOURCE_LABEL[state.nc_src] || ''; $('bk_call_src').textContent = SOURCE_LABEL[state.bk_src] || '';
    $('share_live').checked = state.share !== false;
    message('', ''); render(); updateOnAir(); shareStatus();
  }
  window.addEventListener('storage', function (e) {
    if (e.key === KEY && e.newValue) try { adopt(JSON.parse(e.newValue)); } catch (x) {}
  });

  function resetForm() {
    ['net_date', 'start_time', 'end_time', 'nc_call', 'nc_name', 'bk_call', 'bk_name', 'comments'].forEach(function (id) { $(id).value = ''; });
    $('net_date').value = state.net_date;
    $('share_live').checked = state.share !== false;
    $('nc_call_src').textContent = ''; $('bk_call_src').textContent = '';
    save(); render();
    window.scrollTo(0, 0);
  }

  $('reset').addEventListener('click', function () {
    if (state.checkins.length && !confirm('Clear this net log without submitting it?')) return;
    startOver();
  });
  function startOver() {
    if (state.live_key) pushNow(true);
    state = fresh(); shareNote = ''; watchers = 0; oldLog = askingOld = false; message('', ''); resetForm();
    fillOperators();
  }

  function askAboutOldLog() {
    var n = state.checkins.length;
    message('err', '<strong>This log is from ' + esc(state.net_date) + ' and was never submitted.</strong> It has ' + n + ' check-in' + (n === 1 ? '' : 's') + '. ' +
      '<div class="row"><button class="btn" type="button" id="old_keep">Finish that log</button><button class="btn btn-ghost" type="button" id="old_drop">Discard it and start a new net</button></div>');
    $('old_keep').addEventListener('click', function () {
      // Finishing paperwork, not a net on the air: keep it off the Follow live page
      askingOld = false; state.share = false; state.live_key = ''; $('share_live').checked = false;
      store(); shareStatus();
      message('ok', 'Finish the log for ' + esc(state.net_date) + ' and press Submit. It is not shared on Follow live. Check Net End before you submit.');
    });
    $('old_drop').addEventListener('click', function () {
      if (confirm('Discard the log from ' + state.net_date + '? It was never submitted.')) startOver();
    });
    $('old_keep').focus();
  }

  // On-air indicator: running clock from Net Start until Net End
  function updateOnAir() {
    var el = $('onair'), start = toIso(state.net_date, state.start_hm), end = toIso(state.net_date, state.end_hm);
    if (start && end && end < start) end = new Date(Date.parse(end) + 86400000).toISOString();
    var label = 'Not started', clock = '', cls = 'onair';
    if (oldLog) {
      label = 'Not submitted';
    } else if (start && !end) {
      var secs = Math.max(0, Math.floor((Date.now() - Date.parse(start)) / 1000));
      var h = Math.floor(secs / 3600), m = Math.floor(secs / 60) % 60, sec = secs % 60;
      clock = (h ? h + ':' : '') + String(m).padStart(h ? 2 : 1, '0') + ':' + String(sec).padStart(2, '0');
      label = 'On air'; cls = 'onair live';
    } else if (start && end) {
      label = 'Net closed'; clock = Math.round((Date.parse(end) - Date.parse(start)) / 60000) + ' min'; cls = 'onair closed';
    }
    el.className = cls;
    if ($('onair_label').textContent !== label) $('onair_label').textContent = label; // a change is read aloud
    $('onair_clock').textContent = clock;
  }
  setInterval(updateOnAir, 1000);
  updateOnAir();

  $('share_live').checked = state.share !== false;
  $('share_live').addEventListener('change', function () { state.share = $('share_live').checked; shareNote = ''; save(); shareStatus(); });
  shareStatus();
  if (wantsLive()) schedulePush(1500); // catch the Follow live page up after a reload

  render();
  // A reload cuts lookups off, and a bad connection leaves them not found: try those again
  var unnamed = state.checkins.filter(function (c) { return !c.name && (c.source === 'pending' || c.source === 'not_found'); }).map(function (c) { return c.callsign; });
  if (unnamed.length) lookupRows(unnamed);
  // A tab left open since an earlier day moves on to today by itself
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState !== 'visible') return;
    adopt(load()); // a sleeping tab may have missed the other tab's changes
    if (submitting || askingOld) return;
    if (isYesterdaysBlank()) { state = fresh(); message('', ''); resetForm(); fillOperators(); }
    else if (!oldLog && isLeftOver()) { oldLog = askingOld = true; updateOnAir(); askAboutOldLog(); }
  });

  if (askingOld) { askAboutOldLog(); return; }
  if (state.checkins.length) message('ok', 'Picked up where you left off: ' + state.checkins.length + ' check-ins from this browser.');
  $('new_call').focus();
})();
`;
