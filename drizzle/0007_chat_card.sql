-- Optional, short-lived authorization for ONE exact pending owner prompt.
-- No persistent device trust, change to existing decisions or credential data.
ALTER TABLE owner_prompts ADD COLUMN chat_card TEXT;
