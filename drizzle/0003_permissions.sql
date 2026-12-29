CREATE TABLE agent_permissions (
  id TEXT PRIMARY KEY NOT NULL,
  owner TEXT NOT NULL,
  account TEXT NOT NULL,
  handle TEXT NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  login INTEGER NOT NULL CHECK(login IN (0,1)),
  code INTEGER NOT NULL CHECK(code IN (0,1)),
  pairing INTEGER NOT NULL CHECK(pairing IN (0,1)),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  revoked INTEGER,
  replacement TEXT,
  CHECK(login=1 OR code=1),
  CHECK(pairing<=login),
  CHECK(expires>created),
  CHECK(task!='threads_reader' OR platform='threads')
);
--> statement-breakpoint
CREATE UNIQUE INDEX permission_handle ON agent_permissions(owner,handle);
--> statement-breakpoint
CREATE UNIQUE INDEX permission_scope ON agent_permissions(owner,account,task) WHERE revoked IS NULL;
--> statement-breakpoint
CREATE INDEX permission_history ON agent_permissions(owner,created);
--> statement-breakpoint
ALTER TABLE signin_reviews ADD COLUMN grant_id TEXT;
--> statement-breakpoint
ALTER TABLE signin_reviews ADD COLUMN withdrawn INTEGER;
--> statement-breakpoint
ALTER TABLE signin_reviews ADD COLUMN retired INTEGER;
--> statement-breakpoint
CREATE UNIQUE INDEX queued_for_grant ON signin_reviews(owner,grant_id) WHERE state='pending' AND grant_id IS NOT NULL AND retired IS NULL;
--> statement-breakpoint
CREATE INDEX review_scope ON signin_reviews(owner,grant_id,created);
--> statement-breakpoint
DROP INDEX one_open_review;
--> statement-breakpoint
CREATE UNIQUE INDEX one_open_review ON signin_reviews(owner,task,platform) WHERE state='pending' AND grant_id IS NULL;
