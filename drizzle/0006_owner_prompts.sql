-- Requests for a single owner takeover are deliberately separate from reusable grants.
CREATE TABLE owner_prompts (
  id TEXT PRIMARY KEY NOT NULL,
  owner TEXT NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  signal TEXT NOT NULL CHECK(signal IN ('login','two_factor')),
  state TEXT NOT NULL CHECK(state IN ('pending','approved_once','declined','cancelled','claimed')),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  decided INTEGER,
  account TEXT,
  CHECK(task!='threads_reader' OR platform='threads'),
  CHECK(expires>created),
  CHECK(state!='pending' OR (decided IS NULL AND account IS NULL)),
  CHECK(state NOT IN ('approved_once','claimed') OR (decided IS NOT NULL AND account IS NOT NULL))
);
--> statement-breakpoint
CREATE INDEX prompt_scope ON owner_prompts(owner,task,platform,created);
--> statement-breakpoint
CREATE INDEX prompt_history ON owner_prompts(owner,created);
