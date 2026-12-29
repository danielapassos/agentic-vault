CREATE TABLE standby_checks (
  host TEXT PRIMARY KEY NOT NULL,
  proof_hash TEXT NOT NULL,
  descriptor TEXT,
  created INTEGER NOT NULL,
  seen INTEGER NOT NULL,
  pair_end INTEGER NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  allow_code INTEGER NOT NULL CHECK(allow_code IN (0,1)),
  owner TEXT,
  grant_id TEXT,
  run TEXT UNIQUE,
  trigger_hash TEXT,
  code INTEGER NOT NULL DEFAULT 0 CHECK(code IN (0,1)),
  armed INTEGER,
  expires INTEGER,
  ticket TEXT,
  state TEXT NOT NULL DEFAULT 'waiting' CHECK(state IN ('waiting','armed','queued','running','done','cancelled','expired','interrupted')),
  lease TEXT,
  started INTEGER,
  finished INTEGER,
  result TEXT,
  CHECK(task!='threads_reader' OR platform='threads'),
  CHECK(code<=allow_code),
  CHECK((state='waiting' AND owner IS NULL AND descriptor IS NOT NULL) OR
        (state!='waiting' AND owner IS NOT NULL AND grant_id IS NOT NULL AND run IS NOT NULL AND descriptor IS NULL AND armed IS NOT NULL AND expires>armed)),
  CHECK((state IN ('armed','queued'))=(ticket IS NOT NULL)),
  CHECK((state='running')=(lease IS NOT NULL))
);
--> statement-breakpoint
CREATE UNIQUE INDEX standby_active ON standby_checks(owner,grant_id) WHERE state IN ('armed','queued','running');
--> statement-breakpoint
CREATE INDEX standby_history ON standby_checks(owner,armed);
--> statement-breakpoint
CREATE INDEX standby_cleanup ON standby_checks(state,seen);
--> statement-breakpoint
CREATE TRIGGER standby_revoked AFTER UPDATE OF revoked ON agent_permissions
WHEN NEW.revoked IS NOT NULL
BEGIN
  UPDATE standby_checks SET state='cancelled',finished=NEW.revoked,ticket=NULL,lease=NULL
    WHERE owner=NEW.owner AND grant_id=NEW.id AND state IN ('armed','queued','running');
END;
