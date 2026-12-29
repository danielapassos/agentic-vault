ALTER TABLE standby_checks ADD COLUMN code_mode TEXT CHECK(code_mode IS NULL OR (code=1 AND code_mode IN ('saved','manual')));
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN prompt_id TEXT;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN prompt_end INTEGER;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN prompt_packet TEXT;
--> statement-breakpoint
ALTER TABLE standby_checks ADD COLUMN answer_packet TEXT;
--> statement-breakpoint
CREATE TRIGGER standby_clear_verification AFTER UPDATE OF state ON standby_checks
WHEN OLD.state='running' AND NEW.state!='running' AND OLD.prompt_id IS NOT NULL
BEGIN
  UPDATE standby_checks SET prompt_id=NULL,prompt_end=NULL,prompt_packet=NULL,answer_packet=NULL WHERE host=NEW.host;
END;
