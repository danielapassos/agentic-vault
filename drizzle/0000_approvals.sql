CREATE TABLE desk (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  actor TEXT NOT NULL, pub TEXT, salt TEXT, iv TEXT, wrapped TEXT,
  challenge TEXT, pending_until INTEGER, last_try INTEGER DEFAULT 0,
  session TEXT, expires INTEGER DEFAULT 0, enabled INTEGER DEFAULT 0,
  last_call INTEGER DEFAULT 0
);
--> statement-breakpoint
CREATE TABLE checks (
  id TEXT PRIMARY KEY, actor TEXT NOT NULL, task TEXT NOT NULL CHECK(task IN ('creator','trends')),
  session TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','opened','verified','denied','expired','refused','device','unknown','reconciled','unavailable'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX one_active ON checks(actor) WHERE state IN ('pending','opened','unknown');
