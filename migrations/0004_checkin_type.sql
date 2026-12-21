-- Live logger: what each caller said when checking in.
--   in_out       "in and out" / "no traffic": check me in, nothing to add
--   comment      net control goes back to them for comments at the end
--   announcement net control goes back to them for an announcement at the end
-- Production tracks migrations in d1_migrations: wrangler d1 migrations apply w4trc_netlogs --remote
ALTER TABLE net_checkins ADD COLUMN checkin_type TEXT NOT NULL DEFAULT 'in_out';
