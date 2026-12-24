// src/livenet.ts
//
// Anyone can follow the net as it happens.
//   POST /api/live/push    net control's /live page sends the whole log as it changes
//   GET  /api/live/watch   WebSocket for followers (Durable Object, hibernation API)
//   GET  /api/live/now     the same snapshot as JSON, for anything that can't hold a socket
//   GET  /watch            the public page followers keep open
//
// One Durable Object ("karc") holds the net on the air. KARC runs one net at a time, so followers
// get one fixed link. The first push of a net claims the object (Turnstile-checked when a secret is
// set) and gets back a key; later pushes need that key, so nobody else can write to a live net.
// Another net can take over once the current one has ended or has been quiet for TAKEOVER_MS.
// Submit still saves to D1 exactly as before; the object only carries the live view.

import { DurableObject } from "cloudflare:workers";
import { isNetDate } from "./dates";
import { CHECKIN_TYPES, MAX_CHECKINS, type CheckinType } from "./live";
import { normalizeLookupCallsign, tidyName } from "./lookup";

export const LIVE_NET_NAME = "karc";
export const TAKEOVER_MS = 30 * 60 * 1000;   // a net nobody has touched for 30 minutes can be replaced
export const CLEAR_AFTER_MS = 6 * 60 * 60 * 1000; // the watch page goes back to "no net" 6 hours after the last change

export type WatchCheckin = {
  callsign: string;
  name: string | null;
  is_member: boolean;
  echolink: boolean;
  checkin_type: CheckinType;
  in_at: string | null;
  done: boolean; // net control has gone back to this comment/announcement
};

/** What followers see. No notes, comments or submission id: those stay with net control. */
export type WatchSnapshot = {
  status: "idle" | "live" | "closed" | "ended";
  net_date: string | null;
  start_time: string | null;
  end_time: string | null;
  net_control: { callsign: string; name: string | null } | null;
  backup: { callsign: string; name: string | null } | null;
  checkins: WatchCheckin[];
  updated_at: string | null;
  net_id: number | null; // set once the log is saved
};

export const IDLE: WatchSnapshot = {
  status: "idle", net_date: null, start_time: null, end_time: null, net_control: null, backup: null, checkins: [], updated_at: null, net_id: null,
};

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
function operator(call: unknown, name: unknown) {
  const callsign = normalizeLookupCallsign(str(call) ?? "");
  return callsign ? { callsign, name: tidyName(str(name)) } : null;
}

/** Turn what the /live page sent into the public snapshot. Lenient: a net in progress can have blanks. */
export function parseWatchState(body: any, now = new Date()): WatchSnapshot {
  const s = body && typeof body === "object" ? body : {};
  const net_date = isNetDate(s.net_date) ? s.net_date : null;
  const start_time = isoOrNull(s.start_time);
  const end_time = isoOrNull(s.end_time);

  const seen = new Set<string>();
  const checkins: WatchCheckin[] = [];
  for (const c of Array.isArray(s.checkins) ? s.checkins.slice(0, MAX_CHECKINS) : []) {
    const callsign = normalizeLookupCallsign(str(c?.callsign) ?? "");
    if (!callsign || seen.has(callsign)) continue;
    seen.add(callsign);
    const checkin_type: CheckinType = CHECKIN_TYPES.includes(c?.checkin_type) ? c.checkin_type : "in_out";
    checkins.push({
      callsign,
      name: tidyName(str(c?.name)),
      is_member: c?.source === "member" && !!c?.is_member,
      echolink: !!c?.echolink,
      checkin_type,
      in_at: isoOrNull(c?.in_at),
      done: checkin_type !== "in_out" && !!c?.done,
    });
  }

  return {
    status: s.ended ? "ended" : start_time && end_time ? "closed" : "live",
    net_date,
    start_time,
    end_time,
    net_control: operator(s.net_control_callsign, s.net_control_name),
    backup: operator(s.backup_control_callsign, s.backup_control_name),
    checkins,
    updated_at: now.toISOString(),
    net_id: null,
  };
}

type Stored = { uid: string; key: string; last_push: number; snapshot: WatchSnapshot };
export type PushResult =
  | { ok: true; key: string; watchers: number }
  | { ok: false; reason: "busy" | "bad_key" | "needs_check" };

function randomKey() {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export class LiveNet extends DurableObject {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Browsers ping every so often; answer without waking the object
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  private async current(): Promise<Stored | null> {
    return (await this.ctx.storage.get<Stored>("net")) ?? null;
  }

  private watchers(except?: WebSocket) {
    return this.ctx.getWebSockets().filter((w) => w !== except && w.readyState === WebSocket.OPEN).length;
  }

  private broadcast(message: unknown, except?: WebSocket) {
    const text = JSON.stringify(message);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === except) continue;
      try { ws.send(text); } catch { /* closing socket */ }
    }
  }

  private announce(snapshot: WatchSnapshot, except?: WebSocket) {
    this.broadcast({ type: "net", net: snapshot, watchers: this.watchers(except) }, except);
  }

  /**
   * The /live page's update. `checked` says the worker has done the human check for a first push.
   * `claimKey` is the key the page would like for this net. The page makes it up before its first push, so it
   * still holds the right key if the answer to that push never arrives.
   */
  async push(uid: string, key: string | null, claimKey: string | null, checked: boolean, snapshot: WatchSnapshot): Promise<PushResult> {
    const cur = await this.current();
    const now = Date.now();
    let useKey: string;
    if (cur && cur.uid === uid) {
      if (key !== cur.key && claimKey !== cur.key) return { ok: false, reason: "bad_key" };
      useKey = cur.key;
      // An update that was still on its way when the log was submitted must not reopen the net
      if (cur.snapshot.net_id !== null) return { ok: true, key: useKey, watchers: this.watchers() };
    } else {
      const free = !cur || cur.snapshot.status === "ended" || now - cur.last_push > TAKEOVER_MS;
      if (!free) return { ok: false, reason: "busy" };
      if (!checked) return { ok: false, reason: "needs_check" };
      useKey = claimKey ?? randomKey();
    }
    await this.ctx.storage.put<Stored>("net", { uid, key: useKey, last_push: now, snapshot });
    await this.ctx.storage.setAlarm(now + CLEAR_AFTER_MS);
    this.announce(snapshot);
    return { ok: true, key: useKey, watchers: this.watchers() };
  }

  /** Called after /live/submit saves the net: followers see it closed, with its log number. */
  async finish(uid: string, netId: number | null) {
    const cur = await this.current();
    if (!cur || cur.uid !== uid) return false;
    const snapshot: WatchSnapshot = {
      ...cur.snapshot,
      status: "ended",
      end_time: cur.snapshot.end_time ?? new Date().toISOString(),
      net_id: netId,
      updated_at: new Date().toISOString(),
    };
    await this.ctx.storage.put<Stored>("net", { ...cur, snapshot, last_push: Date.now() });
    await this.ctx.storage.setAlarm(Date.now() + CLEAR_AFTER_MS);
    this.announce(snapshot);
    return true;
  }

  async snapshot(): Promise<{ net: WatchSnapshot; watchers: number }> {
    const cur = await this.current();
    return { net: cur?.snapshot ?? IDLE, watchers: this.watchers() };
  }

  async alarm() {
    await this.ctx.storage.delete("net");
    this.announce(IDLE);
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected a WebSocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    const cur = await this.current();
    const net = cur?.snapshot ?? IDLE;
    server.send(JSON.stringify({ type: "net", net, watchers: this.watchers() }));
    this.broadcast({ type: "watchers", watchers: this.watchers() }, server);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage() {
    // Followers only receive; "ping" is answered by the auto-response above
  }

  async webSocketClose(ws: WebSocket, code: number) {
    try { ws.close(code === 1005 ? 1000 : code, "bye"); } catch { /* already closed */ }
    this.broadcast({ type: "watchers", watchers: this.watchers(ws) }, ws);
  }

  async webSocketError(ws: WebSocket) {
    this.broadcast({ type: "watchers", watchers: this.watchers(ws) }, ws);
  }
}

/* ---------- watch page ---------- */

export const WATCH_STYLES = `
  .watch-list { list-style:none; margin: 16px 0 0; padding: 0; display:grid; gap:8px; }
  .watch-list li { display:grid; grid-template-columns: 2.6rem minmax(7.5rem, auto) 1fr auto; align-items:center; gap: 12px; padding: 12px 14px;
                   border:1px solid var(--border); border-radius: 14px; background: var(--panel-2); }
  .watch-list li.new { animation: arrive 2.4s ease-out; }
  @keyframes arrive { 0% { border-color: var(--amber); box-shadow: 0 0 0 3px rgba(245,165,36,.25); background: rgba(245,165,36,.10); } 100% { } }
  @media (prefers-reduced-motion: reduce) { .watch-list li.new { animation: none; } }
  .watch-list .w-pos { color: var(--faint); font-family: var(--mono); }
  .watch-list .nm { color: var(--muted); min-width: 0; overflow:hidden; text-overflow: ellipsis; white-space: nowrap; }
  .watch-list .tags { display:flex; gap:6px; flex-wrap:wrap; justify-content:flex-end; }
  .tag { display:inline-block; font-size:.75rem; padding:2px 9px; border-radius:999px; border:1px solid var(--border); color:var(--muted); white-space:nowrap; font-weight:600; }
  .tag.member { background:#123a24; border-color:#1d5d36; color:#bff3cf; }
  .tag.el { background:#1d2a4d; border-color:#6a7fd0; color:#dbe3ff; }
  .tag.comment { background:#78350f; border-color:#a16207; color:#fde68a; }
  .tag.announcement { background:#4c1d95; border-color:#7c3aed; color:#ddd6fe; }
  .tag.done { opacity:.55; text-decoration: line-through; }
  .ops { display:flex; gap:22px; flex-wrap:wrap; margin-top:16px; color: var(--muted); }
  .ops b { color: var(--text); font-family: var(--mono); }
  .conn { color: var(--faint); font-size: .85rem; margin-top: 14px; }
  .conn .live-dot { display:inline-block; width:8px; height:8px; border-radius:50%; background: var(--faint); margin-right:6px; vertical-align: middle; }
  .conn.up .live-dot { background:#22c55e; }
  .empty-net { text-align:center; padding: 40px 10px; color: var(--muted); }
  .empty-net h2 { color: var(--text); }
  .share-live { margin-top: 10px; display:flex; gap:10px; align-items:center; flex-wrap:wrap; color: var(--muted); font-size:.9rem; }
  .share-live a { font-family: var(--mono); }
  .share-live .chk { color: var(--text); }
  @media (max-width: 700px) {
    .watch-list li { grid-template-columns: 2rem 1fr auto; grid-template-areas: "pos call tags" "pos nm nm"; row-gap: 2px; padding: 10px 12px; }
    .watch-list .w-pos { grid-area: pos; } .watch-list .call { grid-area: call; } .watch-list .nm { grid-area: nm; } .watch-list .tags { grid-area: tags; }
    .ops { gap: 10px 18px; }
  }
`;

export function renderWatchPage() {
  return `
    <div class="card live">
      <div class="live-hero">
        <div>
          <div class="eyebrow">Follow along</div>
          <h1 id="w_title">KARC net</h1>
          <p class="muted" id="w_sub">Check-ins show up here as net control logs them. No need to reload.</p>
        </div>
        <div class="onair" id="onair"><span class="dot"></span><span id="onair_label" role="status">Connecting</span><span class="clock" id="onair_clock"></span></div>
      </div>

      <div id="w_body"></div>
      <div id="w_say" class="sr-only" role="status"></div>
      <p class="conn" id="conn"><span class="live-dot"></span><span id="conn_text">Connecting...</span></p>
    </div>
    <script>${WATCH_SCRIPT}</script>
  `;
}

// Client script. Kept free of backticks and template placeholders because it sits inside a template literal.
const WATCH_SCRIPT = String.raw`
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var TYPE_LABEL = { in_out: 'In & out', comment: 'Comment', announcement: 'Announcement' };
  var net = null, watchers = 0, seen = null, ws = null, retry = 0, pingTimer = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c]; });
  }
  function hm(iso) {
    if (!iso) return '';
    return new Date(iso).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  }
  function longDate(d) {
    if (!d) return '';
    var t = new Date(d + 'T12:00:00');
    return isNaN(t.getTime()) ? d : t.toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' });
  }
  function op(o) { return o ? '<b>' + esc(o.callsign) + '</b>' + (o.name ? ' ' + esc(o.name) : '') : ''; }

  function render() {
    var body = $('w_body');
    if (!net || net.status === 'idle') {
      $('w_title').textContent = 'KARC net';
      $('w_sub').textContent = 'Check-ins show up here as net control logs them. No need to reload.';
      body.innerHTML = '<div class="empty-net"><h2>No net on the air right now</h2><p>Leave this page open. It fills in by itself when net control starts logging.</p></div>';
      seen = {};
      updateOnAir();
      return;
    }
    $('w_title').textContent = 'KARC net' + (net.net_date ? ', ' + longDate(net.net_date) : '');
    $('w_sub').textContent = net.status === 'ended'
      ? 'This net is closed and its log is saved. Thanks for following along.'
      : 'Check-ins show up here as net control logs them. No need to reload.';

    var list = net.checkins || [];
    var cm = 0, an = 0, el = 0, members = 0;
    list.forEach(function (c) {
      if (c.checkin_type === 'comment') cm++;
      if (c.checkin_type === 'announcement') an++;
      if (c.echolink) el++;
      if (c.is_member) members++;
    });
    var firstRender = seen === null;
    var nowSeen = {};
    var arrived = [];
    var rows = list.map(function (c, i) {
      nowSeen[c.callsign] = true;
      var isNew = !firstRender && !seen[c.callsign];
      if (isNew) arrived.push(c.callsign + (c.name ? ', ' + c.name : ''));
      var tags = '';
      if (c.is_member) tags += '<span class="tag member">Member</span>';
      if (c.echolink) tags += '<span class="tag el">EchoLink</span>';
      if (c.checkin_type !== 'in_out') tags += '<span class="tag ' + esc(c.checkin_type) + (c.done ? ' done' : '') + '" title="' + (c.done ? 'Net control has gone back to them' : 'Waiting for net control to come back') + '">' + esc(TYPE_LABEL[c.checkin_type]) + '</span>';
      return '<li' + (isNew ? ' class="new"' : '') + '>' +
        '<span class="w-pos">' + (i + 1) + '</span>' +
        '<span class="call">' + esc(c.callsign) + '</span>' +
        '<span class="nm">' + esc(c.name || '') + (c.in_at ? ' <span class="t" style="display:inline">&middot; ' + esc(hm(c.in_at)) + '</span>' : '') + '</span>' +
        '<span class="tags">' + tags + '</span>' +
      '</li>';
    });
    seen = nowSeen;
    // The list is redrawn on every change, so screen readers hear only who is new
    if (arrived.length) $('w_say').textContent = 'Checked in: ' + arrived.join('; ');

    body.innerHTML =
      '<div class="ops">' +
        (net.net_control ? '<span>Net control: ' + op(net.net_control) + '</span>' : '') +
        (net.backup ? '<span>Backup: ' + op(net.backup) + '</span>' : '') +
        (net.start_time ? '<span>Started ' + esc(hm(net.start_time)) + '</span>' : '') +
      '</div>' +
      '<div class="stats">' +
        '<div class="stat s-in"><strong>' + list.length + '</strong>Checked in</div>' +
        '<div class="stat"><strong>' + members + '</strong>Members</div>' +
        '<div class="stat"><strong>' + el + '</strong>EchoLink</div>' +
        '<div class="stat s-cm"><strong>' + cm + '</strong>Comments</div>' +
        '<div class="stat s-an"><strong>' + an + '</strong>Announce</div>' +
      '</div>' +
      (rows.length ? '<ol class="watch-list" aria-label="Check-ins">' + rows.join('') + '</ol>'
                   : '<p class="muted" style="margin-top:16px;">No check-ins yet. Net control has opened the log.</p>');
    updateOnAir();
  }

  function updateOnAir() {
    var el = $('onair'), label = 'Off air', clock = '', cls = 'onair';
    if (net && net.status !== 'idle') {
      var start = net.start_time, end = net.end_time;
      if (net.status === 'live' && start) {
        var secs = Math.max(0, Math.floor((Date.now() - Date.parse(start)) / 1000));
        var h = Math.floor(secs / 3600), m = Math.floor(secs / 60) % 60, s = secs % 60;
        clock = (h ? h + ':' : '') + String(m).padStart(h ? 2 : 1, '0') + ':' + String(s).padStart(2, '0');
        label = 'On air'; cls = 'onair live';
      } else if (net.status === 'live') {
        label = 'Getting ready';
      } else {
        label = 'Net closed'; cls = 'onair closed';
        if (start && end) clock = Math.round((Date.parse(end) - Date.parse(start)) / 60000) + ' min';
      }
    }
    el.className = cls;
    if ($('onair_label').textContent !== label) $('onair_label').textContent = label; // a change is read aloud
    $('onair_clock').textContent = clock;
  }

  function setConn(up, text) {
    $('conn').className = 'conn' + (up ? ' up' : '');
    $('conn_text').textContent = text;
  }
  function watchText() {
    return 'Live' + (watchers > 1 ? ' \u00b7 ' + watchers + ' people following along' : '');
  }

  function connect() {
    if (ws && ws.readyState <= 1) return;
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    try { ws = new WebSocket(proto + '//' + location.host + '/api/live/watch'); } catch (e) { return later(); }
    ws.onopen = function () {
      retry = 0;
      setConn(true, watchText());
      clearInterval(pingTimer);
      pingTimer = setInterval(function () { try { ws.send('ping'); } catch (e) {} }, 30000);
    };
    ws.onmessage = function (e) {
      if (e.data === 'pong') return;
      var m; try { m = JSON.parse(e.data); } catch (x) { return; }
      if (typeof m.watchers === 'number') watchers = m.watchers;
      if (m.type === 'net') { net = m.net; render(); }
      setConn(true, watchText());
    };
    ws.onclose = function () { clearInterval(pingTimer); later(); };
    ws.onerror = function () { try { ws.close(); } catch (e) {} };
  }
  function later() {
    setConn(false, 'Reconnecting...');
    var wait = Math.min(30000, 1000 * Math.pow(2, retry++));
    setTimeout(connect, wait);
  }
  // Phones drop sockets when the screen sleeps; reconnect straight away on return
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible' && (!ws || ws.readyState > 1)) { retry = 0; connect(); }
  });

  setInterval(updateOnAir, 1000);
  connect();
})();
`;
