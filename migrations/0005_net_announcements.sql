-- One row per post sent to TryPost, so a net is never announced twice.
-- status: sending = request in progress, sent = TryPost accepted it,
-- unknown = no clear answer (not retried, since it may have gone out)
CREATE TABLE IF NOT EXISTS net_announcements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  net_date TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL CHECK (target IN ('facebook', 'discord')),
  status TEXT NOT NULL DEFAULT 'sending' CHECK (status IN ('sending', 'sent', 'unknown')),
  content TEXT NOT NULL,
  trypost_id TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(net_date, kind, target)
);
