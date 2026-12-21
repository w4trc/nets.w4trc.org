-- Live logger: mark check-ins that net control goes back to for comments at the end of the net.
-- Production tracks migrations in d1_migrations: wrangler d1 migrations apply w4trc_netlogs --remote
ALTER TABLE net_checkins ADD COLUMN has_comments INTEGER NOT NULL DEFAULT 0;
