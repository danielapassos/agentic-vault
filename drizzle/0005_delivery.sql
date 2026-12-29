ALTER TABLE standby_checks ADD COLUMN allow_stop INTEGER NOT NULL DEFAULT 0 CHECK(allow_stop IN (0,1));
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN linked_device TEXT;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN report_nonce TEXT;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN report_hash TEXT;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN report_end INTEGER;
--> statement-breakpoint
CREATE UNIQUE INDEX standby_report ON standby_checks(report_hash) WHERE report_hash IS NOT NULL;
--> statement-breakpoint
CREATE TRIGGER standby_report_revoked AFTER UPDATE OF revoked ON agent_permissions
WHEN NEW.revoked IS NOT NULL
BEGIN
  UPDATE standby_checks SET report_hash=NULL,report_nonce=NULL,report_end=NULL
    WHERE owner=NEW.owner AND grant_id=NEW.id AND report_hash IS NOT NULL;
END;
--> statement-breakpoint
CREATE TABLE linked_hosts (
  device TEXT PRIMARY KEY NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  public_key TEXT NOT NULL,
  stamp INTEGER NOT NULL,
  pulse TEXT NOT NULL,
  seen INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('link_only','available','waiting','busy','review','offline')),
  slot TEXT,
  signature TEXT NOT NULL,
  owner TEXT,
  linked INTEGER,
  until INTEGER,
  request_id TEXT,
  request_end INTEGER,
  read_nonce TEXT,
  read_hash TEXT UNIQUE,
  read_end INTEGER,
  prepare_hash TEXT UNIQUE,
  prepare_grant TEXT,
  prepare_end INTEGER,
  CHECK(task!='threads_reader' OR platform='threads'),
  CHECK((state='waiting')=(slot IS NOT NULL)),
  CHECK((owner IS NULL AND linked IS NULL AND until IS NULL) OR (owner IS NOT NULL AND linked IS NOT NULL AND until>linked)),
  CHECK((request_id IS NULL)=(request_end IS NULL))
);
--> statement-breakpoint
CREATE INDEX linked_host_owner ON linked_hosts(owner,until);
--> statement-breakpoint
CREATE INDEX linked_host_seen ON linked_hosts(seen);
--> statement-breakpoint
CREATE TRIGGER link_grant_revoked AFTER UPDATE OF revoked ON agent_permissions
WHEN NEW.revoked IS NOT NULL
BEGIN
  UPDATE linked_hosts SET prepare_hash=NULL,prepare_grant=NULL,prepare_end=NULL,request_id=NULL,request_end=NULL
    WHERE owner=NEW.owner AND prepare_grant=NEW.id;
END;
