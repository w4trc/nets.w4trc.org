-- Live check-in logger (/live): net times, backup net control, and one row per check-in.
-- Applied to production 2026-12-21 (recorded in d1_migrations). New migrations: wrangler d1 migrations apply w4trc_netlogs --remote
-- (ALTER TABLE ... ADD COLUMN is not repeatable; running it twice errors on the first line and changes nothing.)

ALTER TABLE nets ADD COLUMN start_time TEXT;               -- ISO 8601 UTC, when net control opened the net
ALTER TABLE nets ADD COLUMN end_time TEXT;                 -- ISO 8601 UTC, when the net was closed
ALTER TABLE nets ADD COLUMN backup_control_callsign TEXT;
ALTER TABLE nets ADD COLUMN backup_control_name TEXT;
ALTER TABLE nets ADD COLUMN submission_uid TEXT;           -- set by /live so a double-tapped Submit saves once

CREATE UNIQUE INDEX IF NOT EXISTS idx_nets_submission_uid ON nets (submission_uid) WHERE submission_uid IS NOT NULL;

CREATE TABLE IF NOT EXISTS net_checkins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  net_id INTEGER NOT NULL REFERENCES nets(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,                 -- order checked in
  callsign TEXT NOT NULL,
  name TEXT,
  lookup_source TEXT,                        -- member | local_ham | hamdb | qrz | callook | manual | not_found
  is_member INTEGER NOT NULL DEFAULT 0,
  via_echolink INTEGER NOT NULL DEFAULT 0,
  checked_in_at TEXT,                        -- ISO 8601 UTC; NULL = listed but never checked in
  checked_out_at TEXT,                       -- ISO 8601 UTC; NULL = stayed to the end
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_net_checkins_net ON net_checkins (net_id, position);
CREATE INDEX IF NOT EXISTS idx_net_checkins_callsign ON net_checkins (callsign);

-- Names found for callsigns, so regulars are not looked up again every week.
CREATE TABLE IF NOT EXISTS callsign_cache (
  callsign TEXT PRIMARY KEY,
  name TEXT,
  source TEXT NOT NULL,
  is_member INTEGER NOT NULL DEFAULT 0,
  fetched_at TEXT NOT NULL
);
