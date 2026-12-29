CREATE TABLE vault_copies (
  owner TEXT NOT NULL PRIMARY KEY,
  revision TEXT NOT NULL,
  salt TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ciphertext BLOB NOT NULL,
  modified INTEGER NOT NULL,
  CHECK(length(ciphertext) BETWEEN 16 AND 1800016)
);
