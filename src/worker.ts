// src/worker.ts

import * as Sentry from "@sentry/cloudflare";
import { accessEmail, isSameOrigin } from "./access";
import { LOGO_PNG_BASE64 } from "./logo";
import {
  CHECKIN_TYPE_LABEL, LIVE_STYLES, renderLivePage, parseLiveSubmission, saveLiveNet, handleCallsignLookup, json, type LiveSubmission,
} from "./live";
import { LIVE_NET_NAME, WATCH_STYLES, renderWatchPage, parseWatchState, type LiveNet } from "./livenet";

import { announcementText, localNow, runAnnouncements, type AnnounceEnv, type Roster } from "./announce";

export { LiveNet } from "./livenet";

export interface Env extends AnnounceEnv {
  DB: D1Database;
  ACCESS_TEAM_DOMAIN?: string; // var: Cloudflare Access team, for /signup/admin and /net/:id (see src/access.ts)
  ACCESS_AUD?: string;    // var: AUD tag of the nets Access application
  MAIL_FROM: string;      // e.g., "W4TRC Nets <no-reply@w4trc.org>"
  MAIL_FROM_NAME: string; // (not used by Resend; kept for compatibility)
  DISTRO?: string;        // comma-separated, static in wrangler.jsonc "vars"
  SIGNUP_NOTIFY_TOKEN?: string; // shared secret for cron-triggered signup summary emails
  RESEND_API_KEY: string; // secret
  TURNSTILE_SITE_KEY: string;   // public site key
  TURNSTILE_SECRET_KEY: string; // private secret key
  SENTRY_DSN?: string;          // add via wrangler secret
  SENTRY_ENVIRONMENT?: string;  // optional (e.g., "production", "staging")
  SENTRY_RELEASE?: string;      // optional (git sha/build id)
  MEMBERSHIP_LOOKUP_URL?: string; // var: members.w4trc.org callsign lookup for /live
  NETS_LOOKUP_TOKEN?: string;     // secret: bearer token for MEMBERSHIP_LOOKUP_URL
  QRZ_USERNAME?: string;          // optional secret: QRZ XML lookups
  QRZ_PASSWORD?: string;          // optional secret
  LIVE_NET: DurableObjectNamespace<LiveNet>; // the net on the air, for /watch (see src/livenet.ts)
}

/* ---------- HTML shell + styles ---------- */
const HTML = (body: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<meta name="theme-color" content="#070b14"/>
<title>W4TRC Net Logging</title>
<link rel="icon" type="image/png" href="/logo.png"/>
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin/>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;700&family=Space+Grotesk:wght@500;600;700&display=swap"/>
<style>
  /* Colors and type follow the w4trc.org design system: dark calm surfaces,
     warm amber accent, brand blue for depth. */
  :root {
    --bg: #070b14; --panel: #0d1321; --panel-2: #0a101c;
    --border: rgba(255,255,255,.08); --border-strong: rgba(255,255,255,.16);
    --text: #e7e9ef; --muted: #a3abba; --faint: #6f7889;
    --amber: #f5a524; --amber-soft: #fbbf4d; --on-amber: #1a1204;
    --brand: #3b82f6; --brand-deep: #1d4ed8;
    --accent: var(--amber); --accent-b: var(--amber-soft);
    --ok: #0f2d1a; --okb: #1d5d36; --err: #2d0f14; --errb: #5d1d27;
    --display: "Space Grotesk", Inter, ui-sans-serif, system-ui, sans-serif;
    --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    color-scheme: dark;
  }
  * { box-sizing: border-box; }
  html, body { min-height: 100%; }
  body {
    margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial;
    color: var(--text); background-color: var(--bg);
    background-image:
      radial-gradient(60rem 40rem at 85% -10%, rgba(59,130,246,.16), transparent 60%),
      radial-gradient(50rem 35rem at -10% 30%, rgba(59,130,246,.08), transparent 60%),
      radial-gradient(40rem 30rem at 100% 80%, rgba(245,165,36,.07), transparent 60%);
    background-attachment: fixed;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 0 24px 64px; }

  /* Site header: club logo and the nets pages */
  .site-head { display:flex; align-items:center; justify-content:space-between; gap:14px; padding: 18px 0 20px; flex-wrap: wrap; }
  .brand { display:flex; align-items:center; gap:12px; color: var(--text); text-decoration:none; }
  .brand img { width: 46px; height: 46px; border-radius: 50%; box-shadow: 0 0 0 3px rgba(245,165,36,.25), 0 8px 24px rgba(0,0,0,.5); background:#fff; }
  .brand b { display:block; font-family: var(--display); font-size: 1.15rem; letter-spacing: .01em; }
  .brand small { display:block; color: var(--faint); font-size: .78rem; letter-spacing: .14em; text-transform: uppercase; }
  .site-nav { display:flex; gap:4px; flex-wrap: wrap; }
  .site-nav a { color: var(--muted); text-decoration:none; font-weight:600; font-size:.92rem; padding: 8px 12px; border-radius: 999px; }
  .site-nav a:hover { color: var(--text); background: rgba(255,255,255,.05); }
  .site-nav a.on { color: var(--on-amber); background: var(--amber); }

  .card {
    background: linear-gradient(180deg, rgba(255,255,255,.035), rgba(255,255,255,.015)), var(--panel);
    border: 1px solid var(--border); border-radius: 20px; padding: 24px;
    box-shadow: 0 1px 0 rgba(255,255,255,.05) inset, 0 24px 48px -16px rgba(0,0,0,.7);
  }
  h1, h2 { font-family: var(--display); letter-spacing: -.01em; }
  h1 { font-size: 2rem; margin: 0 0 6px; }
  h2 { margin: 0 0 12px; }
  p.muted { color: var(--muted); margin: 0 0 16px; }
  label { display:block; font-weight:600; margin: 12px 0 6px; color: #d4d8e2; }
  input, textarea {
    width: 100%; padding: 12px 14px; border-radius: 12px; border: 1px solid var(--border-strong);
    background: rgba(5,8,15,.6); color: var(--text); outline: none; font-family: inherit;
    transition: border-color .15s, box-shadow .15s;
  }
  input:focus, textarea:focus { border-color: var(--amber); box-shadow: 0 0 0 3px rgba(245,165,36,.18); }
  input::placeholder, textarea::placeholder { color: var(--faint); }
  input[type="date"], input[type="number"], input[type="time"] { padding: 10px 12px; }
  textarea { resize: vertical; }
  .grid-2 { display: grid; gap: 14px; grid-template-columns: 1fr; }
  @media (min-width: 900px) { .grid-2 { grid-template-columns: 1fr 1fr; } }
  .btn {
    display: inline-block; padding: 11px 18px; border-radius: 12px; border: 1px solid var(--amber-soft);
    background: linear-gradient(180deg, var(--amber-soft), var(--amber)); color: var(--on-amber);
    font-weight: 700; font-family: inherit; font-size: .95rem; cursor: pointer; margin-top: 14px; text-decoration:none;
    box-shadow: 0 6px 18px -6px rgba(245,165,36,.55);
  }
  .btn:hover { filter: brightness(1.06); }
  .btn:disabled { opacity: .6; cursor: default; }
  .btn-ghost { background: transparent; color: var(--text); border-color: var(--border-strong); box-shadow: none; }
  .btn-ghost:hover { background: rgba(255,255,255,.05); }
  table { width:100%; border-collapse: collapse; margin-top: 12px; }
  th, td { padding: 10px 8px; border-bottom: 1px solid var(--border); text-align:left; }
  th { color: var(--faint); font-size: .76rem; text-transform: uppercase; letter-spacing: .12em; font-weight: 600; }
  .ok { background: var(--ok); border:1px solid var(--okb); padding:10px 12px; border-radius: 12px; margin-bottom:12px; }
  .err { background: var(--err); border:1px solid var(--errb); padding:10px 12px; border-radius: 12px; margin-bottom:12px; }
  a { color: var(--amber-soft); }
  .spacer { height: 6px; }
  .mono { font-family: var(--mono); white-space: pre-wrap; }
  .row { display:flex; gap:10px; flex-wrap: wrap; margin-top: 8px; }
  @media (max-width: 700px) {
    .site-head { padding: 12px 0 14px; }
    .brand img { width: 38px; height: 38px; }
    .site-nav { width: 100%; }
    .site-nav a { padding: 6px 10px; font-size: .85rem; }
  }
${LIVE_STYLES}
${WATCH_STYLES}
</style>
</head>
<body>
  <div class="wrap">
    <header class="site-head">
      <a class="brand" href="https://w4trc.org/nets"><img src="/logo.png" alt="" width="46" height="46"/><span><b>W4TRC Nets</b><small>Kingsport Amateur Radio Club</small></span></a>
      <nav class="site-nav" aria-label="Nets pages">
        <a href="/watch">Follow live</a><a href="/live">Live log</a><a href="/submit">Past net</a><a href="/view">History</a><a href="/signup">Sign up</a>
      </nav>
    </header>
    ${body}
  </div>
  <script>(function(){var p=location.pathname;document.querySelectorAll('.site-nav a').forEach(function(a){if(a.getAttribute('href')===p)a.classList.add('on');});})();</script>
</body>
</html>`;

/* ---------- Small helpers ---------- */
function redirect(to: string, code = 302) {
  return new Response(null, { status: code, headers: { Location: to } });
}
function textOrUndefined(v: unknown) { return (typeof v === 'string' && v.trim().length) ? v.trim() : undefined; }
function intOrZero(v: unknown) { const n = Number(v); return Number.isFinite(n) ? Math.floor(n) : 0; }
function escapeHtml(s: string) {
  return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[c] as string));
}
function loginNeeded() {
  const body = `
    <div class="card">
      <h1>Club login needed</h1>
      <p class="muted">This page needs a W4TRC Google login. If you signed in and still see this, that account doesn't have access.</p>
      <p class="row">
        <a class="btn" href="/cdn-cgi/access/logout">Sign in with another account</a>
        <a class="btn btn-ghost" href="/view">Net History</a>
      </p>
    </div>`;
  return new Response(HTML(body), { status: 403, headers: PRIVATE_HTML });
}
const PRIVATE_HTML = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" };

type NetRole = "primary" | "backup";
type NetSignupRecord = {
  net_date: string;
  role: NetRole;
  operator_name: string;
  operator_email: string;
  operator_callsign: string;
};
type SlotAssignment = {
  operator_name: string;
  operator_callsign: string;
  source: "signup" | "override";
};
type RecurringOverrideRule = {
  label: string;
  role: NetRole;
  operator_name: string;
  operator_callsign: string;
  type: "every_n_weeks" | "nth_weekday_of_month";
  every_weeks?: number;
  anchor_date?: string;
  weekday?: number; // 0=Sun..6=Sat
  nth?: number; // 1..5
};

// Dates to hide from the signup schedule (ISO format YYYY-MM-DD)
const SKIPPED_DATES: string[] = [
  "2026-03-08", // net cancelled this week
];

const RECURRING_OVERRIDES: RecurringOverrideRule[] = [
  {
    label: "George DeVault second Sunday",
    role: "primary",
    operator_name: "George DeVault",
    operator_callsign: "W3KPT",
    type: "nth_weekday_of_month",
    nth: 2,
    weekday: 0, // Sunday
  },
];

function isValidNetDate(v: string) {
  return /^\d{4}-\d{2}-\d{2}$/.test(v);
}

function isValidEmail(v: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
}

function normalizeCallsign(v: string) {
  return v.trim().toUpperCase();
}

function titleRole(role: NetRole) {
  return role === "primary" ? "Primary" : "Backup";
}

function formatDateDisplay(isoDate: string) {
  const [year, month, day] = isoDate.split("-").map(Number);
  const dt = new Date(Date.UTC(year, month - 1, day));
  return new Intl.DateTimeFormat("en-US", {
    weekday: "short",
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  }).format(dt);
}

function parseIsoDateUTC(isoDate: string) {
  const [year, month, day] = isoDate.split("-").map(Number);
  return new Date(Date.UTC(year, month - 1, day));
}

function toIsoDateUTC(d: Date) {
  return d.toISOString().slice(0, 10);
}

function dayDiffUTC(fromDate: Date, toDate: Date) {
  const ms = toDate.getTime() - fromDate.getTime();
  return Math.floor(ms / (24 * 3600 * 1000));
}

function matchesRecurringOverride(rule: RecurringOverrideRule, isoDate: string, defaultWeekday: number) {
  if (!isValidNetDate(isoDate)) return false;
  const date = parseIsoDateUTC(isoDate);
  const weekday = date.getUTCDay();
  const targetWeekday = rule.weekday ?? defaultWeekday;

  if (rule.type === "every_n_weeks") {
    if (!rule.anchor_date || !rule.every_weeks || rule.every_weeks < 1) return false;
    if (weekday !== targetWeekday) return false;
    const anchor = parseIsoDateUTC(rule.anchor_date);
    const days = dayDiffUTC(anchor, date);
    if (days < 0) return false;
    if (days % 7 !== 0) return false;
    const weeks = Math.floor(days / 7);
    return weeks % rule.every_weeks === 0;
  }

  if (rule.type === "nth_weekday_of_month") {
    if (!rule.nth || rule.nth < 1 || rule.nth > 5) return false;
    if (weekday !== targetWeekday) return false;
    const day = date.getUTCDate();
    const nth = Math.floor((day - 1) / 7) + 1;
    return nth === rule.nth;
  }

  return false;
}

function resolveRecurringOverride(netDate: string, role: NetRole, defaultWeekday: number): SlotAssignment | undefined {
  for (const rule of RECURRING_OVERRIDES) {
    if (rule.role !== role) continue;
    if (!matchesRecurringOverride(rule, netDate, defaultWeekday)) continue;
    return {
      operator_name: rule.operator_name,
      operator_callsign: normalizeCallsign(rule.operator_callsign),
      source: "override",
    };
  }
  return undefined;
}

function buildScheduleDates(defaultWeekday: number, fromDate: Date, horizonDays: number, maxRows: number) {
  const set = new Set<string>();
  const start = new Date(Date.UTC(fromDate.getUTCFullYear(), fromDate.getUTCMonth(), fromDate.getUTCDate()));

  for (let i = 0; i <= horizonDays; i++) {
    const d = new Date(start);
    d.setUTCDate(start.getUTCDate() + i);
    const iso = toIsoDateUTC(d);
    const weekday = d.getUTCDay();
    if (SKIPPED_DATES.includes(iso)) continue;

    if (weekday === defaultWeekday) set.add(iso);

    for (const rule of RECURRING_OVERRIDES) {
      if (matchesRecurringOverride(rule, iso, defaultWeekday)) {
        set.add(iso);
        break;
      }
    }
  }

  return Array.from(set).sort((a, b) => a.localeCompare(b)).slice(0, maxRows);
}

function buildSignupFormUrl(netDate: string, role: NetRole, err?: string) {
  const base = `/signup/new?net_date=${encodeURIComponent(netDate)}&role=${encodeURIComponent(role)}`;
  if (!err) return base;
  return `${base}&err=${encodeURIComponent(err)}`;
}

function slotCell(netDate: string, role: NetRole, assignment?: SlotAssignment) {
  if (assignment) {
    const recurring = assignment.source === "override" ? `<div class="muted">Recurring assignment</div>` : "";
    return `
      <div><strong>${escapeHtml(assignment.operator_callsign)}</strong></div>
      <div>${escapeHtml(assignment.operator_name)}</div>
      ${recurring}
    `;
  }

  const signupUrl = `/signup/new?net_date=${encodeURIComponent(netDate)}&role=${encodeURIComponent(role)}`;
  return `
    <a class="btn" href="${signupUrl}">Sign up as ${titleRole(role)}</a>
  `;
}

async function verifyTurnstile(request: Request, env: Env, token: string | null) {
  if (!env.TURNSTILE_SECRET_KEY) return { success: true, skipped: true }; // fail-open if env not set (optional)
  if (!token) return { success: false, code: "MISSING_TOKEN" };

  const body = new URLSearchParams({
    secret: env.TURNSTILE_SECRET_KEY,
    response: token,
    remoteip: request.headers.get("CF-Connecting-IP") ?? ""
  });

  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body
  });

  const data = await r.json<any>();
  return data as { success: boolean; "error-codes"?: string[] };
}


/* ---------- Email via Resend ---------- */
async function sendMail(env: Env, subject: string, htmlBody: string) {
  const toList = (env.DISTRO ?? '').split(',').map(s => s.trim()).filter(Boolean);
  if (!toList.length) return { ok: true, skipped: true };

  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "authorization": `Bearer ${env.RESEND_API_KEY}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      from: env.MAIL_FROM,         // e.g., "W4TRC Nets <no-reply@w4trc.org>"
      to: toList,                  // array of recipients
      subject,
      html: htmlBody
    })
  });

  return { ok: r.ok, status: r.status, statusText: r.statusText };
}

async function loadSignupAssignmentsForDates(env: Env, dates: string[]) {
  const map = new Map<string, SlotAssignment>();
  if (!dates.length) return map;

  const placeholders = dates.map((_, i) => `?${i + 1}`).join(", ");
  const { results } = await env.DB.prepare(
    `SELECT net_date, role, operator_name, operator_callsign
     FROM net_signups
     WHERE net_date IN (${placeholders})
     ORDER BY net_date ASC, role ASC, id DESC`
  ).bind(...dates).all();

  for (const r of results ?? []) {
    const row = r as Pick<NetSignupRecord, "net_date" | "role" | "operator_name" | "operator_callsign">;
    const key = `${row.net_date}:${row.role}`;
    // Keep only the first row per slot from id DESC ordering.
    if (map.has(key)) continue;
    map.set(key, {
      operator_name: row.operator_name,
      operator_callsign: row.operator_callsign,
      source: "signup",
    });
  }

  return map;
}

function isSignupNotifyAuthorized(request: Request, env: Env) {
  const expected = env.SIGNUP_NOTIFY_TOKEN;
  if (!expected) return false;

  const auth = request.headers.get("authorization") ?? "";
  if (auth.startsWith("Bearer ")) {
    const token = auth.slice("Bearer ".length).trim();
    if (token === expected) return true;
  }

  const url = new URL(request.url);
  const key = url.searchParams.get("key");
  return key === expected;
}

async function handleSignupNotifyUpcoming(request: Request, env: Env) {
  if (!env.SIGNUP_NOTIFY_TOKEN) {
    return new Response("Missing SIGNUP_NOTIFY_TOKEN", { status: 500 });
  }
  if (!isSignupNotifyAuthorized(request, env)) {
    return new Response("Unauthorized", { status: 401 });
  }

  const weekday = await inferNetWeekday(env);
  const upcomingDates = buildScheduleDates(weekday, new Date(), 28, 2);
  const byDateAndRole = await loadSignupAssignmentsForDates(env, upcomingDates);

  const scheduleRows = upcomingDates.map((netDate) => {
    const primary = resolveRecurringOverride(netDate, "primary", weekday) ?? byDateAndRole.get(`${netDate}:primary`);
    const backup = resolveRecurringOverride(netDate, "backup", weekday) ?? byDateAndRole.get(`${netDate}:backup`);
    return { netDate, primary, backup };
  });

  const titleSpan =
    scheduleRows.length === 0
      ? "No upcoming nets found"
      : scheduleRows.length === 1
        ? formatDateDisplay(scheduleRows[0].netDate)
        : `${formatDateDisplay(scheduleRows[0].netDate)} and ${formatDateDisplay(scheduleRows[scheduleRows.length - 1].netDate)}`;

  const subject = `W4TRC Net Coordinators (Next 2 Weeks): ${titleSpan}`;
  const rowsHtml = scheduleRows
    .map(({ netDate, primary, backup }) => `
      <tr>
        <td style="padding:8px;border:1px solid #ddd;">${escapeHtml(formatDateDisplay(netDate))}</td>
        <td style="padding:8px;border:1px solid #ddd;">${primary ? `${escapeHtml(primary.operator_callsign)} (${escapeHtml(primary.operator_name)})` : `<em>Open</em>`}</td>
        <td style="padding:8px;border:1px solid #ddd;">${backup ? `${escapeHtml(backup.operator_callsign)} (${escapeHtml(backup.operator_name)})` : `<em>Open</em>`}</td>
      </tr>
    `)
    .join("");

  const htmlBody = `
    <h2>W4TRC Net Coordinators (Next 2 Weeks)</h2>
    <p>Generated at ${escapeHtml(new Date().toISOString())}</p>
    <table style="border-collapse:collapse;border:1px solid #ddd;">
      <thead>
        <tr>
          <th style="padding:8px;border:1px solid #ddd;text-align:left;">Net Date</th>
          <th style="padding:8px;border:1px solid #ddd;text-align:left;">Primary Controller</th>
          <th style="padding:8px;border:1px solid #ddd;text-align:left;">Backup Controller</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml || `<tr><td style="padding:8px;border:1px solid #ddd;" colspan="3">No upcoming net dates found.</td></tr>`}
      </tbody>
    </table>
  `;

  const mail = await sendMail(env, subject, htmlBody);
  const payload = {
    ok: !!mail.ok,
    mail,
    generated_at: new Date().toISOString(),
    weeks: scheduleRows.map(({ netDate, primary, backup }) => ({
      net_date: netDate,
      primary: primary ? `${primary.operator_callsign} (${primary.operator_name})` : null,
      backup: backup ? `${backup.operator_callsign} (${backup.operator_name})` : null,
    })),
  };

  return new Response(JSON.stringify(payload, null, 2), {
    status: mail.ok ? 200 : 502,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/* ---------- Route handlers ---------- */
async function handleHome() {
  return redirect('https://w4trc.org/nets', 301);
}

async function handleSubmitGET(env?: Env) {
  const today = new Date().toISOString().slice(0,10);
  const body = `
    <div class="card">
      <h1>W4TRC Net Submission</h1>
      <p class="muted">Submit totals for the weekly net. Fields marked * are required. For any questions, please email netcontrol@w4trc.org</p>
      <p class="row" style="margin-top:0;"><a class="btn" href="/live">Running the net now? Use the live check-in log</a></p>

      <!-- Turnstile loader -->
      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>

      <form method="post" action="/submit" autocomplete="off">
        <!-- Honeypot for basic bots -->
        <input type="text" name="website" tabindex="-1" aria-hidden="true"
               style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden;" />

        <div class="grid-2">
          <div>
            <label for="net_date">Net Date *</label>
            <input id="net_date" name="net_date" type="date" required value="${today}" />
          </div>
        </div>

        <div class="grid-2">
          <div>
            <label for="net_control_callsign">Net Control Callsign *</label>
            <input id="net_control_callsign" name="net_control_callsign" required placeholder="e.g., W4TRC" />
          </div>
          <div>
            <label for="net_control_name">Net Control Name *</label>
            <input id="net_control_name" name="net_control_name" required placeholder="Full name" />
          </div>
        </div>

        <div>
          <label for="check_ins_count"># of Check-ins *</label>
          <input id="check_ins_count" name="check_ins_count" type="number" min="0" required />
        </div>

        <div class="spacer"></div>

        <div>
          <label for="check_ins_list">List of Check-ins (one per line or comma-separated)</label>
          <textarea id="check_ins_list" name="check_ins_list" rows="7" placeholder="K4ABC, KN4XYZ, ..."></textarea>
        </div>

        <div>
          <label for="comments">Comments</label>
          <textarea id="comments" name="comments" rows="6" placeholder="Anything notable about the net..."></textarea>
        </div>

        <!-- Turnstile widget (Managed mode, dark fits your theme) -->
        <div class="cf-turnstile" data-sitekey="${env?.TURNSTILE_SITE_KEY ?? ''}" data-theme="dark"></div>

        <button class="btn" type="submit">Save</button>
      </form>
      <p class="muted" style="margin-top:10px;">After submission, totals are on <a href="/view">/view</a>. Full check-ins & comments are on per-entry pages, which need a club Google login.</p>
      <p class="row">
        <a class="btn btn-ghost" href="/signup">Net Sign Up</a>
      </p>
    </div>
  `;
  return new Response(HTML(body), { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

/* ---------- Live check-in logger (see src/live.ts) ---------- */
async function handleLiveGET(env: Env) {
  return new Response(HTML(renderLivePage(env.TURNSTILE_SITE_KEY ?? "")), {
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
  });
}

async function handleLiveDefaults(request: Request, env: Env) {
  const url = new URL(request.url);
  const date = url.searchParams.get("date") ?? "";
  if (!isValidNetDate(date)) return json({ error: "Invalid date" }, 400);
  const weekday = await inferNetWeekday(env);
  const byDateAndRole = await loadSignupAssignmentsForDates(env, [date]);
  const pick = (role: NetRole) => {
    const a = resolveRecurringOverride(date, role, weekday) ?? byDateAndRole.get(`${date}:${role}`);
    return a ? { callsign: a.operator_callsign, name: a.operator_name } : null;
  };
  return json({ net_date: date, primary: pick("primary"), backup: pick("backup") });
}

function liveEmail(s: LiveSubmission, id: number | null) {
  const fmt = (iso: string | null) => iso
    ? new Intl.DateTimeFormat("en-US", { hour: "numeric", minute: "2-digit", timeZone: "America/New_York", timeZoneName: "short" }).format(new Date(iso))
    : "—";
  const checkedIn = s.checkins;
  const rows = s.checkins.map((c, i) => `
    <tr>
      <td style="padding:6px;border:1px solid #ddd;">${i + 1}</td>
      <td style="padding:6px;border:1px solid #ddd;"><strong>${escapeHtml(c.callsign)}</strong></td>
      <td style="padding:6px;border:1px solid #ddd;">${escapeHtml(c.name ?? "")}${c.source === "member" ? " (member)" : ""}</td>
      <td style="padding:6px;border:1px solid #ddd;">${c.echolink ? "EchoLink" : ""}</td>
      <td style="padding:6px;border:1px solid #ddd;">${escapeHtml(CHECKIN_TYPE_LABEL[c.checkin_type])}</td>
      <td style="padding:6px;border:1px solid #ddd;">${escapeHtml(c.notes ?? "")}</td>
    </tr>`).join("");
  return {
    subject: `W4TRC Net: ${s.net_date} — ${checkedIn.length} check-ins (${s.net_control_callsign})`,
    html: `
      <h2>W4TRC Net Report — ${escapeHtml(s.net_date)}</h2>
      <p><strong>Net Control:</strong> ${escapeHtml(s.net_control_name)} (${escapeHtml(s.net_control_callsign)})<br/>
         <strong>Backup:</strong> ${s.backup_control_callsign ? `${escapeHtml(s.backup_control_name ?? "")} (${escapeHtml(s.backup_control_callsign)})` : "—"}<br/>
         <strong>Start / End:</strong> ${escapeHtml(fmt(s.start_time))} – ${escapeHtml(fmt(s.end_time))}<br/>
         <strong>Check-ins:</strong> ${checkedIn.length} (${checkedIn.filter((c) => c.echolink).length} on EchoLink)</p>
      <table style="border-collapse:collapse;border:1px solid #ddd;">
        <thead><tr><th>#</th><th>Callsign</th><th>Name</th><th>Mode</th><th>Said</th><th>Notes</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="6" style="padding:6px;">No check-ins.</td></tr>`}</tbody>
      </table>
      <p><strong>Comments:</strong><br/><pre>${escapeHtml(s.comments)}</pre></p>
      <p>View all: <a href="https://nets.w4trc.org/view">https://nets.w4trc.org/view</a>${id ? ` · This net: <a href="https://nets.w4trc.org/net/${id}">https://nets.w4trc.org/net/${id}</a>` : ""}</p>
    `,
  };
}

function liveNet(env: Env) {
  return env.LIVE_NET.get(env.LIVE_NET.idFromName(LIVE_NET_NAME));
}

async function handleWatchGET() {
  return new Response(HTML(renderWatchPage()), {
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
  });
}

/** Net control's page sends the whole log here as it changes; the Durable Object passes it on to /watch. */
async function handleLivePushPOST(request: Request, env: Env) {
  let body: any;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid request" }, 400); }
  const uid = typeof body?.uid === "string" && /^[A-Za-z0-9-]{8,64}$/.test(body.uid) ? body.uid : null;
  if (!uid) return json({ ok: false, error: "Missing submission id" }, 400);
  const key = typeof body?.key === "string" && body.key ? body.key.slice(0, 100) : null;

  // The first push of a net takes over /watch, so it gets the same human check as Submit
  let checked = false;
  if (!key) {
    const outcome = await verifyTurnstile(request, env, typeof body?.turnstile === "string" ? body.turnstile : null);
    if (!outcome.success) return json({ ok: false, reason: "needs_check", error: "Finish the human check to go live" }, 403);
    checked = true;
  }

  const snapshot = parseWatchState({ ...body.state, ended: !!body.ended });
  const result = await liveNet(env).push(uid, key, checked, snapshot);
  if (!result.ok) {
    const error = result.reason === "busy" ? "Another net is showing on the Follow live page right now" : "This page lost its place on the Follow live page; reload to go live again";
    return json({ ok: false, reason: result.reason, error }, result.reason === "busy" ? 409 : 403);
  }
  return json(result);
}

async function handleLiveNow(env: Env) {
  const r = await liveNet(env).snapshot();
  return new Response(JSON.stringify(r), {
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*" },
  });
}

async function handleLiveSubmitPOST(request: Request, env: Env) {
  let body: any;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid request" }, 400); }

  const outcome = await verifyTurnstile(request, env, typeof body?.turnstile === "string" ? body.turnstile : null);
  if (!outcome.success) return json({ ok: false, error: "Human check failed, please complete it and submit again" }, 403);

  const parsed = parseLiveSubmission(body);
  if ("error" in parsed) return json({ ok: false, error: parsed.error }, 400);
  const s = parsed.value;

  const { id, duplicate } = await saveLiveNet(env.DB, s);
  if (!duplicate) {
    const mail = liveEmail(s, id);
    await sendMail(env, mail.subject, mail.html);
  }

  // People following on /watch see the net closed, linked to its saved log
  try { await liveNet(env).finish(s.uid, id); } catch (err) { Sentry.captureException(err); }

  Sentry.setTag("net.action", "live-submit");
  return json({ ok: true, id, duplicate, check_ins_count: s.checkins.length });
}



async function handleSubmitPOST(request: Request, env: Env) {
  const form = await request.formData();

  // Honeypot: if filled, pretend success and bail
  const website = textOrUndefined(form.get('website'));
  if (website) {
    const body = `
      <div class="card">
        <div class="ok"><strong>Saved!</strong> Thanks for sending your log.</div>
        <p class="muted">If this was a mistake, you can <a href="/submit">try again</a>.</p>
      </div>`;
    return new Response(HTML(body), { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }

  // Turnstile verification
  const token = (form.get("cf-turnstile-response") as string) ?? null;
  const outcome = await verifyTurnstile(request, env, token);
  if (!outcome.success) {
    const msg =
      ("error-codes" in outcome && Array.isArray(outcome["error-codes"]) && outcome["error-codes"].length)
        ? outcome["error-codes"].join(", ")
        : ("code" in outcome && outcome.code ? outcome.code : "Verification failed");
    const body = `<div class="card err"><strong>Human check failed.</strong> ${escapeHtml(msg)}. Please try again.</div>`;
    return new Response(HTML(body), { status: 403, headers: { 'content-type': 'text/html; charset=utf-8' } });
  }

  // --- existing field parsing & insert logic (unchanged) ---
  const net_date = textOrUndefined(form.get('net_date'));
  const net_control_callsign = textOrUndefined(form.get('net_control_callsign'));
  const net_control_name = textOrUndefined(form.get('net_control_name'));
  const check_ins_count = intOrZero(form.get('check_ins_count'));
  const check_ins_list = textOrUndefined(form.get('check_ins_list')) ?? '';
  const comments = textOrUndefined(form.get('comments')) ?? '';

  if (!net_date || !net_control_callsign || !net_control_name || Number.isNaN(check_ins_count)) {
    const body = `<div class="card err"><strong>Missing required fields.</strong> Please check the form and try again.</div>`;
    return new Response(HTML(body), { status: 400, headers: { 'content-type': 'text/html; charset=utf-8' } });
  }

  const stmt = env.DB.prepare(
    `INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list, comments)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
  ).bind(net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list, comments);

  const result = await stmt.run();
  const lastRowId = (result as any)?.meta?.last_row_id ?? (result as any)?.lastRowId;

  const subject = `W4TRC Net: ${net_date} — ${check_ins_count} check-ins (${net_control_callsign})`;
  const htmlBody = `
    <h2>W4TRC Net Report — ${net_date}</h2>
    <p><strong>Net Control:</strong> ${escapeHtml(net_control_name)} (${escapeHtml(net_control_callsign)})<br/>
       <strong>Check-ins:</strong> ${check_ins_count}</p>
    <p><strong>List:</strong><br/><pre>${escapeHtml(check_ins_list)}</pre></p>
    <p><strong>Comments:</strong><br/><pre>${escapeHtml(comments)}</pre></p>
    <p>View all: <a href="https://nets.w4trc.org/view">https://nets.w4trc.org/view</a></p>
  `;
  await sendMail(env, subject, htmlBody);

  const body = `
    <div class="card">
      <div class="ok"><strong>Saved!</strong> Thanks for sending your log.</div>
      <h2>Submission recorded</h2>
      <p>
        <a class="btn" href="/submit">Submit another</a>
        &nbsp; <a class="btn btn-ghost" href="/view">Go to View</a>
        ${lastRowId ? `&nbsp; <a class="btn btn-ghost" href="/net/${lastRowId}">View this entry (club login required)</a>` : ``}
      </p>
    </div>`;

  // inside handleSubmitPOST()
  Sentry.addBreadcrumb({ category: "net", message: "Submit POST received" });
  Sentry.setTag("net.action", "submit");
  Sentry.setUser({ ip_address: "auto" }); // already captured with sendDefaultPii, but explicit is ok

  return new Response(HTML(body), { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

async function inferNetWeekday(env: Env) {
  const { results } = await env.DB.prepare(
    `SELECT net_date FROM nets ORDER BY net_date DESC, id DESC LIMIT 24`
  ).all();

  const counts = new Array<number>(7).fill(0);
  for (const r of results ?? []) {
    const netDate = typeof (r as any).net_date === "string" ? (r as any).net_date : "";
    if (!isValidNetDate(netDate)) continue;
    const [year, month, day] = netDate.split("-").map(Number);
    const weekday = new Date(Date.UTC(year, month - 1, day)).getUTCDay();
    counts[weekday] += 1;
  }

  let bestDay = 4; // Thursday default
  let bestCount = -1;
  for (let i = 0; i < counts.length; i++) {
    if (counts[i] > bestCount) {
      bestCount = counts[i];
      bestDay = i;
    }
  }
  return bestDay;
}

async function handleSignupGET(request: Request, env: Env) {
  const weekday = await inferNetWeekday(env);
  const upcomingDates = buildScheduleDates(weekday, new Date(), 140, 20);
  const byDateAndRole = await loadSignupAssignmentsForDates(env, upcomingDates);

  const url = new URL(request.url);
  const ok = textOrUndefined(url.searchParams.get("ok"));
  const err = textOrUndefined(url.searchParams.get("err"));

  const rows = upcomingDates
    .map((netDate) => {
      const primary = resolveRecurringOverride(netDate, "primary", weekday) ?? byDateAndRole.get(`${netDate}:primary`);
      const backup = resolveRecurringOverride(netDate, "backup", weekday) ?? byDateAndRole.get(`${netDate}:backup`);
      return `
        <tr>
          <td><strong>${escapeHtml(formatDateDisplay(netDate))}</strong></td>
          <td>${slotCell(netDate, "primary", primary)}</td>
          <td>${slotCell(netDate, "backup", backup)}</td>
        </tr>
      `;
    })
    .join("");

  const body = `
    <div class="card">
      <h1>W4TRC Net Operator Sign Up</h1>
      <p class="muted">Sign up for upcoming weekly nets. Each date has one primary and one backup net controller slot. Email addresses are kept private.</p>
      ${ok ? `<div class="ok"><strong>Saved.</strong> You are signed up for the selected slot.</div>` : ""}
      ${err ? `<div class="err"><strong>Could not save.</strong> ${escapeHtml(err)}</div>` : ""}
      <table>
        <thead>
          <tr>
            <th>Date</th>
            <th>Primary Controller</th>
            <th>Backup Controller</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
      <p class="row">
        <a class="btn btn-ghost" href="/submit">Submit Net Log</a>
        <a class="btn btn-ghost" href="/view">View Net History</a>
      </p>
    </div>
  `;

  return new Response(HTML(body), { headers: { "content-type": "text/html; charset=utf-8" } });
}

async function handleSignupNewGET(request: Request, env: Env) {
  const url = new URL(request.url);
  const net_date = textOrUndefined(url.searchParams.get("net_date"));
  const roleRaw = textOrUndefined(url.searchParams.get("role"));
  const err = textOrUndefined(url.searchParams.get("err"));

  if (!net_date || !isValidNetDate(net_date)) return redirect("/signup?err=Invalid+net+date");
  if (!roleRaw || (roleRaw !== "primary" && roleRaw !== "backup")) return redirect("/signup?err=Invalid+role");

  const role = roleRaw as NetRole;
  const weekday = await inferNetWeekday(env);
  const recurring = resolveRecurringOverride(net_date, role, weekday);
  if (recurring) {
    return redirect(`/signup?err=${encodeURIComponent(`${titleRole(role)} is pre-assigned to ${recurring.operator_callsign} for ${net_date}`)}`);
  }

  const existing = await env.DB.prepare(
    `SELECT id FROM net_signups WHERE net_date = ?1 AND role = ?2`
  ).bind(net_date, role).first();
  if (existing) {
    return redirect(`/signup?err=${encodeURIComponent(`${titleRole(role)} slot is already taken for ${net_date}`)}`);
  }

  const body = `
    <div class="card">
      <h1>Sign Up for Net Control</h1>
      <p class="muted"><strong>Date:</strong> ${escapeHtml(formatDateDisplay(net_date))} (${escapeHtml(net_date)})<br/>
      <strong>Role:</strong> ${escapeHtml(titleRole(role))}</p>
      ${err ? `<div class="err"><strong>Could not save.</strong> ${escapeHtml(err)}</div>` : ""}
      <form method="post" action="/signup/new">
        <input type="hidden" name="net_date" value="${escapeHtml(net_date)}" />
        <input type="hidden" name="role" value="${escapeHtml(role)}" />

        <label for="operator_name">Name *</label>
        <input id="operator_name" name="operator_name" required />

        <label for="operator_email">Email *</label>
        <input id="operator_email" name="operator_email" type="email" required />

        <label for="operator_callsign">Callsign *</label>
        <input id="operator_callsign" name="operator_callsign" required />

        <button class="btn" type="submit">Confirm Signup</button>
        <a class="btn btn-ghost" href="/signup">Back to Schedule</a>
      </form>
    </div>
  `;

  return new Response(HTML(body), { headers: { "content-type": "text/html; charset=utf-8" } });
}

async function handleSignupNewPOST(request: Request, env: Env) {
  const form = await request.formData();
  const net_date = textOrUndefined(form.get("net_date"));
  const roleRaw = textOrUndefined(form.get("role"));
  const operator_name = textOrUndefined(form.get("operator_name"));
  const operator_email = textOrUndefined(form.get("operator_email"));
  const operator_callsign = textOrUndefined(form.get("operator_callsign"));

  if (!net_date || !isValidNetDate(net_date)) return redirect("/signup?err=Invalid+net+date");
  if (!roleRaw || (roleRaw !== "primary" && roleRaw !== "backup")) return redirect("/signup?err=Invalid+role");

  const role = roleRaw as NetRole;
  const weekday = await inferNetWeekday(env);
  const recurring = resolveRecurringOverride(net_date, role, weekday);
  if (recurring) {
    return redirect(`/signup?err=${encodeURIComponent(`${titleRole(role)} is pre-assigned to ${recurring.operator_callsign} for ${net_date}`)}`);
  }

  if (!operator_name) return redirect(buildSignupFormUrl(net_date, role, "Name is required"));
  if (!operator_email || !isValidEmail(operator_email)) return redirect(buildSignupFormUrl(net_date, role, "Valid email is required"));
  if (!operator_callsign) return redirect(buildSignupFormUrl(net_date, role, "Callsign is required"));

  const callsign = normalizeCallsign(operator_callsign);

  const existing = await env.DB.prepare(
    `SELECT id FROM net_signups WHERE net_date = ?1 AND role = ?2`
  ).bind(net_date, role).first();

  if (existing) {
    return redirect(`/signup?err=${encodeURIComponent(`${titleRole(role)} slot is already taken for ${net_date}`)}`);
  }

  await env.DB.prepare(
    `INSERT INTO net_signups (net_date, role, operator_name, operator_email, operator_callsign)
     VALUES (?1, ?2, ?3, ?4, ?5)`
  ).bind(net_date, role, operator_name, operator_email, callsign).run();

  return redirect("/signup?ok=1");
}

async function handleSignupAdminGET(request: Request, env: Env) {
  const url = new URL(request.url);
  const err = textOrUndefined(url.searchParams.get("err"));
  const ok = textOrUndefined(url.searchParams.get("ok"));

  const email = await accessEmail(request, env);
  if (!email) return loginNeeded();

  const { results } = await env.DB.prepare(
    `SELECT id, net_date, role, operator_name, operator_email, operator_callsign, created_at
     FROM net_signups
     ORDER BY net_date ASC, role ASC, id ASC`
  ).all();

  const rows = (results ?? [])
    .map((r: any) => `
      <tr>
        <td>${escapeHtml(String(r.net_date ?? ""))}</td>
        <td>${escapeHtml(titleRole(r.role === "backup" ? "backup" : "primary"))}</td>
        <td>${escapeHtml(String(r.operator_callsign ?? ""))}</td>
        <td>${escapeHtml(String(r.operator_name ?? ""))}</td>
        <td>${escapeHtml(String(r.operator_email ?? ""))}</td>
        <td>${escapeHtml(String(r.created_at ?? ""))}</td>
        <td>
          <form method="post" action="/signup/admin/delete" onsubmit="return confirm('Delete this registration?');">
            <input type="hidden" name="id" value="${escapeHtml(String(r.id ?? ""))}" />
            <button class="btn" type="submit">Delete</button>
          </form>
        </td>
      </tr>
    `)
    .join("");

  const body = `
    <div class="card">
      <h1>Signup Admin</h1>
      <p class="muted">Manage net signup registrations. Signed in as ${escapeHtml(email)}.</p>
      ${ok ? `<div class="ok"><strong>Success.</strong> ${escapeHtml(ok)}</div>` : ""}
      ${err ? `<div class="err"><strong>Error.</strong> ${escapeHtml(err)}</div>` : ""}
      <table>
        <thead>
          <tr>
            <th>Date</th>
            <th>Role</th>
            <th>Callsign</th>
            <th>Name</th>
            <th>Email</th>
            <th>Created</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>${rows || `<tr><td colspan="7">No signups yet.</td></tr>`}</tbody>
      </table>
      <p class="row">
        <a class="btn btn-ghost" href="/cdn-cgi/access/logout">Log Out</a>
        <a class="btn btn-ghost" href="/signup">Back to Schedule</a>
      </p>
    </div>
  `;
  return new Response(HTML(body), { headers: PRIVATE_HTML });
}

async function handleSignupAdminDeletePOST(request: Request, env: Env) {
  if (!(await accessEmail(request, env))) return loginNeeded();
  if (!isSameOrigin(request)) return new Response("Bad Origin", { status: 403 });

  const form = await request.formData();
  const idRaw = textOrUndefined(form.get("id"));
  const id = Number(idRaw);
  if (!idRaw || !Number.isFinite(id) || id <= 0) return redirect("/signup/admin?err=Invalid+signup+id");

  const result = await env.DB.prepare(`DELETE FROM net_signups WHERE id = ?1`).bind(id).run();
  const changed = (result as any)?.meta?.changes ?? 0;
  if (!changed) return redirect("/signup/admin?err=Signup+not+found");

  return redirect("/signup/admin?ok=Registration+deleted");
}



async function handleView(env: Env, request: Request) {
  const url = new URL(request.url);
  const requestedLimit = Number(url.searchParams.get("limit") ?? "300");
  const limit = Number.isFinite(requestedLimit) ? Math.max(50, Math.min(Math.floor(requestedLimit), 500)) : 300;

  let results: unknown[] = [];
  let partialNotice = "";
  try {
    const q = await env.DB.prepare(
      `SELECT id, net_date, net_control_callsign, net_control_name, check_ins_count
       FROM nets ORDER BY net_date DESC, id DESC LIMIT ?1`
    ).bind(limit).all();
    results = q.results ?? [];
  } catch (err) {
    // D1 can occasionally time out on larger reads under load; retry with a smaller page.
    const q = await env.DB.prepare(
      `SELECT id, net_date, net_control_callsign, net_control_name, check_ins_count
       FROM nets ORDER BY net_date DESC, id DESC LIMIT 100`
    ).all();
    results = q.results ?? [];
    partialNotice = `<div class="err"><strong>Partial results shown.</strong> D1 timed out on the full query, so only the latest 100 rows are displayed.</div>`;
    Sentry.captureException(err);
  }

  const rows = (results ?? []).map((r: any) => `
    <tr>
      <td><a href="/net/${r.id}">${r.net_date}</a></td>
      <td>${escapeHtml(r.net_control_callsign)}</td>
      <td>${escapeHtml(r.net_control_name)}</td>
      <td>${r.check_ins_count}</td>
    </tr>`).join('');

  const body = `
    <div class="card">
      <h1>W4TRC Nets — History</h1>
      <p class="muted">Click a date to view full details. Comments are visible on detail pages only (requires a club Google login).</p>
      ${partialNotice}
      <table>
        <thead><tr><th>Date</th><th>Control (Call)</th><th>Control (Name)</th><th># Check-ins</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4">No records yet.</td></tr>`}</tbody>
      </table>
      <p class="row">
        <a class="btn btn-ghost" href="/signup">Net Sign Up</a>
        <a class="btn btn-ghost" href="/submit">Submit Net Log</a>
      </p>
    </div>`;
  return new Response(HTML(body), { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

/* ----- Per-net detail (club Google login, see src/access.ts) ----- */
async function handleNetDetailGET(request: Request, env: Env, id: number) {
  if (!(await accessEmail(request, env))) return loginNeeded();
  return await renderNetDetail(env, id);
}

async function renderNetDetail(env: Env, id: number) {
  // SELECT * so this page still works before migrations/0003 adds the live-logger columns
  const row = await env.DB.prepare(`SELECT * FROM nets WHERE id = ?1`).bind(id).first();
  if (!row) {
    return new Response(HTML(`<div class="card err"><strong>Not found.</strong></div>`), {
      status: 404,
      headers: { 'content-type': 'text/html; charset=utf-8' }
    });
  }
  const net = row as Record<string, unknown>;

  let checkins: any[] = [];
  try {
    const q = await env.DB.prepare(
      `SELECT *
       FROM net_checkins WHERE net_id = ?1 ORDER BY position ASC`
    ).bind(id).all();
    checkins = q.results ?? [];
  } catch { /* table not created yet */ }

  const fmtTime = (v: unknown) => typeof v === "string" && v
    ? new Intl.DateTimeFormat("en-US", { hour: "numeric", minute: "2-digit", timeZone: "America/New_York" }).format(new Date(v))
    : "";
  const liveInfo = (net.start_time || net.end_time || net.backup_control_callsign) ? `
      <div class="grid-3" style="margin-top:10px;">
        <div><label>Net Start</label><input readonly value="${escapeHtml(fmtTime(net.start_time))}"/></div>
        <div><label>Net End</label><input readonly value="${escapeHtml(fmtTime(net.end_time))}"/></div>
        <div><label>Backup Net Control</label><input readonly value="${escapeHtml([net.backup_control_callsign, net.backup_control_name].filter(Boolean).join(" — "))}"/></div>
      </div>` : "";
  const checkinsTable = checkins.length ? `
      <div style="margin-top:14px;" class="table-wrap">
        <label>Check-ins</label>
        <table>
          <thead><tr><th>#</th><th>Callsign</th><th>Name</th><th>Found in</th><th>EchoLink</th><th>Said</th><th>Notes</th></tr></thead>
          <tbody>${checkins.map((c) => `
            <tr>
              <td>${escapeHtml(String(c.position ?? ""))}</td>
              <td class="call">${escapeHtml(String(c.callsign ?? ""))}</td>
              <td>${escapeHtml(String(c.name ?? ""))}</td>
              <td><span class="badge ${escapeHtml(String(c.lookup_source ?? ""))}">${escapeHtml(String(c.lookup_source ?? "").replace("_", " "))}</span></td>
              <td>${c.via_echolink ? "Yes" : ""}</td>
              <td>${escapeHtml((CHECKIN_TYPE_LABEL as Record<string, string>)[String(c.checkin_type ?? "in_out")] ?? "")}</td>
              <td>${escapeHtml(String(c.notes ?? ""))}</td>
            </tr>`).join("")}
          </tbody>
        </table>
      </div>` : "";

  const body = `
    <div class="card">
      <h1>Net Details — ${String(net.net_date ?? "")}</h1>
      <p class="muted">Entry #${String(net.id ?? "")} • Created ${escapeHtml(String(net.created_at ?? ""))}</p>
      <div class="grid-2">
        <div>
          <label>Net Control (Callsign)</label>
          <input readonly value="${escapeHtml(String(net.net_control_callsign ?? ""))}"/>
        </div>
        <div>
          <label>Net Control (Name)</label>
          <input readonly value="${escapeHtml(String(net.net_control_name ?? ""))}"/>
        </div>
      </div>
      ${liveInfo}
      <div style="margin-top:10px;">
        <label># of Check-ins</label>
        <input readonly value="${String(net.check_ins_count ?? 0)}"/>
      </div>
      ${checkinsTable}

      ${checkins.length ? "" : `
      <div style="margin-top:14px;">
        <label>Check-ins List</label>
        <div class="card" style="padding:12px; margin-top:4px;">
          <div class="mono">${escapeHtml(String(net.check_ins_list ?? ""))}</div>
        </div>
      </div>`}

      <div style="margin-top:14px;">
        <label>Comments</label>
        <div class="card" style="padding:12px; margin-top:4px;">
          <div class="mono">${escapeHtml(String(net.comments ?? ""))}</div>
        </div>
      </div>

      <p class="row">
        <a class="btn btn-ghost" href="/view">Back to list</a>
      </p>
    </div>
  `;
  return new Response(HTML(body), { headers: PRIVATE_HTML });
}

/* ----- JSON endpoints for Hugo / analysis ----- */
async function handleApiStats(env: Env) {
  const last = await env.DB.prepare(
    `SELECT net_date, check_ins_count FROM nets ORDER BY net_date DESC, id DESC LIMIT 1`
  ).first();

  const today = new Date().toISOString().slice(0,10);
  const d90 = new Date(Date.now() - 90*24*3600*1000).toISOString().slice(0,10);
  const d180 = new Date(Date.now() - 180*24*3600*1000).toISOString().slice(0,10);

  const avg90 = await env.DB.prepare(
    `SELECT avg(check_ins_count) as avg FROM nets WHERE net_date >= ?1 AND net_date <= ?2`
  ).bind(d90, today).first();

  const avg180 = await env.DB.prepare(
    `SELECT avg(check_ins_count) as avg FROM nets WHERE net_date >= ?1 AND net_date <= ?2`
  ).bind(d180, today).first();

  const payload = {
    last_check_ins: (last as any)?.check_ins_count ?? null,
    last_date: (last as any)?.net_date ?? null,
    avg_90d: round2((avg90 as any)?.avg),
    avg_180d: round2((avg180 as any)?.avg),
    generated_at: new Date().toISOString(),
  };

  return new Response(JSON.stringify(payload), {
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*'
    }
  });
}

async function handleApiNets(env: Env, request: Request) {
  const url = new URL(request.url);
  const limit = Math.min(Number(url.searchParams.get('limit') ?? '500'), 2000);
  const { results } = await env.DB.prepare(
    `SELECT id, net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list, created_at
     FROM nets ORDER BY net_date DESC, id DESC LIMIT ?1`
  ).bind(limit).all();

  return new Response(JSON.stringify(results ?? []), {
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*'
    }
  });
}

/* ----- Net posts through TryPost (src/announce.ts) ----- */
async function nextNetRoster(env: Env, now: Date): Promise<Roster | null> {
  const weekday = await inferNetWeekday(env);
  // From yesterday in UTC, so tonight's net still counts after midnight UTC
  const { date: today } = localNow(now);
  const netDate = buildScheduleDates(weekday, new Date(now.getTime() - 24 * 3600 * 1000), 15, 5).find((d) => d >= today);
  if (!netDate) return null;
  const byDateAndRole = await loadSignupAssignmentsForDates(env, [netDate]);
  const pick = (role: NetRole) => resolveRecurringOverride(netDate, role, weekday) ?? byDateAndRole.get(`${netDate}:${role}`);
  return { netDate, primary: pick("primary"), backup: pick("backup") };
}

async function announceNets(env: Env, now: Date) {
  if (!env.TRYPOST_API_KEY) return; // posting is off
  const roster = await nextNetRoster(env, now);
  if (!roster) return;
  const { errors } = await runAnnouncements(env, roster, now);
  for (const error of errors) {
    console.error(`Net post failed: ${error}`);
    Sentry.captureException(new Error(`Net post failed: ${error}`));
  }
}

// Officers only: how the posts for the next net would read, and what was sent
async function handlePostsAdminGET(request: Request, env: Env) {
  if (!(await accessEmail(request, env))) return loginNeeded();
  const roster = await nextNetRoster(env, new Date());
  const { results } = await env.DB.prepare(
    `SELECT net_date, kind, target, status, created_at FROM net_announcements ORDER BY id DESC LIMIT 20`
  ).all<{ net_date: string; kind: string; target: string; status: string; created_at: string }>();
  const preview = (title: string, text: string) => `<h3>${title}</h3><p class="mono">${escapeHtml(text)}</p>`;
  const previews = !roster ? "<p>No upcoming net.</p>" : [
    preview("Facebook: announcement", announcementText(env, "announce", "facebook", roster, false)),
    preview("Discord: announcement", announcementText(env, "announce", "discord", roster, false)),
    preview("Discord: net control needed", announcementText(env, "call", "discord", { ...roster, primary: undefined }, false)),
  ].join("");
  const rows = (results ?? []).map((r) =>
    `<tr>${[r.net_date, r.kind, r.target, r.status, r.created_at].map((v) => `<td>${escapeHtml(v)}</td>`).join("")}</tr>`).join("");
  return new Response(HTML(`
    <div class="card">
      <h1>Net posts</h1>
      <p class="muted">${env.TRYPOST_API_KEY ? "Posting is on for the accounts set in wrangler.jsonc." : "Posting is off: TRYPOST_API_KEY isn't set."}</p>
      ${roster ? `<h2>Next net: ${escapeHtml(formatDateDisplay(roster.netDate))}</h2>` : ""}
      ${previews}
      <h2>Sent</h2>
      <table><thead><tr><th>Net</th><th>Post</th><th>Where</th><th>Status</th><th>Time (UTC)</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="5">Nothing yet.</td></tr>`}</tbody></table>
    </div>`), { headers: PRIVATE_HTML });
}

async function handleApiUpcoming(env: Env) {
  const weekday = await inferNetWeekday(env);
  const dates = buildScheduleDates(weekday, new Date(), 14, 1);
  const netDate = dates[0] ?? null;

  if (!netDate) {
    return new Response("No upcoming net\nNobody\nNobody", {
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*' }
    });
  }

  const byDateAndRole = await loadSignupAssignmentsForDates(env, [netDate]);
  const primary = resolveRecurringOverride(netDate, "primary", weekday) ?? byDateAndRole.get(`${netDate}:primary`) ?? null;
  const backup = resolveRecurringOverride(netDate, "backup", weekday) ?? byDateAndRole.get(`${netDate}:backup`) ?? null;

  const fmt = (a: SlotAssignment | null) => a ? `${a.operator_name} - ${a.operator_callsign}` : "Nobody";
  const body = `${netDate}\nPrimary: ${fmt(primary)}\nBackup: ${fmt(backup)}`;

  return new Response(body, {
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*' }
  });
}

function round2(n: any) {
  const x = Number(n);
  return Number.isFinite(x) ? Math.round(x * 100)/100 : null;
}

export default Sentry.withSentry(
  (env: Env) => ({
    dsn: env.SENTRY_DSN,                // from secret
    tracesSampleRate: 1.0,              // capture 100% of traces; tune in prod
    enableLogs: true,                   // forward CF logs to Sentry
    sendDefaultPii: true,               // captures IP and similar PII
    environment: env.SENTRY_ENVIRONMENT || "production",
    release: env.SENTRY_RELEASE,        // optional, improves source map linking
    integrations: [],                   // (optional) add custom integrations here
  }),
  {
    async fetch(request: Request, env: Env, ctx) {
      // Helpful: add some request context for every event
      Sentry.setTag("cf.worker", "w4trc-net-logging");
      Sentry.setTag("request.method", request.method);
      Sentry.setTag("request.urlpath", new URL(request.url).pathname);

      try {
        const url = new URL(request.url);
        const { pathname } = url;

        if (pathname === "/" || pathname === "") return handleHome();

        if (pathname === "/submit" && request.method === "GET") return handleSubmitGET(env);
        if (pathname === "/submit" && request.method === "POST") return handleSubmitPOST(request, env);

        if (pathname === "/logo.png" && request.method === "GET") {
          return new Response(Uint8Array.from(atob(LOGO_PNG_BASE64), (c) => c.charCodeAt(0)), {
            headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" },
          });
        }
        if (pathname === "/live" && request.method === "GET") return handleLiveGET(env);
        if (pathname === "/live/submit" && request.method === "POST") return handleLiveSubmitPOST(request, env);
        if (pathname === "/watch" && request.method === "GET") return handleWatchGET();
        if (pathname === "/api/live/push" && request.method === "POST") return handleLivePushPOST(request, env);
        if (pathname === "/api/live/now" && request.method === "GET") return handleLiveNow(env);
        if (pathname === "/api/live/watch" && request.method === "GET") return liveNet(env).fetch(request);
        if (pathname === "/api/live/defaults" && request.method === "GET") return handleLiveDefaults(request, env);
        if (pathname === "/api/callsign" && request.method === "GET") return handleCallsignLookup(request, env);

        if (pathname === "/signup" && request.method === "GET") return handleSignupGET(request, env);
        if (pathname === "/signup/new" && request.method === "GET") return handleSignupNewGET(request, env);
        if (pathname === "/signup/new" && request.method === "POST") return handleSignupNewPOST(request, env);
        if (pathname === "/signup/notify/upcoming" && (request.method === "GET" || request.method === "POST")) {
          return handleSignupNotifyUpcoming(request, env);
        }
        if (pathname === "/signup/admin" && request.method === "GET") return handleSignupAdminGET(request, env);
        if (pathname === "/signup/admin/delete" && request.method === "POST") return handleSignupAdminDeletePOST(request, env);

        if (pathname === "/signup/admin/posts" && request.method === "GET") return handlePostsAdminGET(request, env);

        if (pathname === "/view" && request.method === "GET") return handleView(env, request);

        // Per-net detail: /net/:id (behind Cloudflare Access)
        if (pathname.startsWith("/net/")) {
          const idStr = pathname.slice("/net/".length).trim();
          const id = Number(idStr);
          if (!Number.isFinite(id) || id <= 0) return new Response("Bad ID", { status: 400 });

          if (request.method === "GET") return handleNetDetailGET(request, env, id);
        }

        if (pathname === "/api/stats" && request.method === "GET") return handleApiStats(env);
        if (pathname === "/api/nets" && request.method === "GET") return handleApiNets(env, request);
        if (pathname === "/api/upcoming" && request.method === "GET") return handleApiUpcoming(env);

        // CORS preflight for /api/*
        if (pathname.startsWith("/api/") && request.method === "OPTIONS") {
          return new Response(null, {
            headers: {
              "access-control-allow-origin": "*",
              "access-control-allow-methods": "GET, OPTIONS",
              "access-control-allow-headers": "content-type",
            },
          });
        }

        return new Response("Not Found", { status: 404 });
      } catch (err) {
        // Capture and return a safe response
        Sentry.captureException(err);
        return new Response("Internal Error", { status: 500 });
      }
    },

    // Every hour (wrangler.jsonc "triggers")
    async scheduled(controller, env: Env) {
      await announceNets(env, new Date(controller.scheduledTime));
    },
  } satisfies ExportedHandler<Env>,
);
