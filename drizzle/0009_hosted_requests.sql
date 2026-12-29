CREATE TABLE hosted_requests (
  id TEXT PRIMARY KEY NOT NULL,
  owner TEXT NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  receipt_hash TEXT UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('pending','used','declined','cancelled')),
  CHECK((state='pending')=(receipt_hash IS NOT NULL)),
  CHECK(task!='threads_reader' OR platform='threads'),
  CHECK(expires>created)
);
--> statement-breakpoint
CREATE INDEX hosted_request_scope ON hosted_requests(owner,platform,created);
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN request_ref TEXT;
--> statement-breakpoint
CREATE UNIQUE INDEX hosted_request_once ON standby_checks(request_ref) WHERE request_ref IS NOT NULL;
--> statement-breakpoint
CREATE TRIGGER hosted_request_used AFTER UPDATE OF request_ref ON standby_checks
WHEN NEW.request_ref IS NOT NULL
BEGIN
  UPDATE hosted_requests SET state='used',receipt_hash=NULL WHERE id=NEW.request_ref AND owner=NEW.owner AND state='pending';
END;
--> statement-breakpoint
CREATE TRIGGER hosted_request_revoked AFTER UPDATE OF revoked ON agent_permissions
WHEN NEW.revoked IS NOT NULL
BEGIN
  UPDATE hosted_requests SET state='cancelled',receipt_hash=NULL WHERE owner=NEW.owner AND task=NEW.task AND platform=NEW.platform AND state='pending';
END;
--> statement-breakpoint
CREATE TRIGGER hosted_request_unlinked AFTER UPDATE OF owner ON linked_hosts
WHEN OLD.owner IS NOT NULL AND NEW.owner IS NULL
BEGIN
  UPDATE hosted_requests SET state='cancelled',receipt_hash=NULL WHERE owner=OLD.owner AND task=OLD.task AND platform=OLD.platform AND state='pending';
END;
