CREATE TABLE signin_reviews (
  id TEXT NOT NULL PRIMARY KEY,
  owner TEXT NOT NULL,
  task TEXT NOT NULL CHECK(task IN ('creator','trends','signins','threads_reader')),
  platform TEXT NOT NULL CHECK(platform IN ('instagram','threads','tiktok')),
  signal TEXT NOT NULL CHECK(signal IN ('login','two_factor')),
  state TEXT NOT NULL CHECK(state IN ('pending','handoff','declined','prepared','cancelled')),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  decided INTEGER
);
--> statement-breakpoint
CREATE INDEX review_owner ON signin_reviews(owner,created);
--> statement-breakpoint
CREATE UNIQUE INDEX one_open_review ON signin_reviews(owner,task,platform) WHERE state='pending';
