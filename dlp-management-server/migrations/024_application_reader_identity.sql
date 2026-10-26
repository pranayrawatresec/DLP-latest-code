-- Publisher identifies the signer; application rules grant sensitive reads.
-- Schema only: preserve all existing allow/deny rules, scopes and audit history.
-- Application approvals must be created explicitly through the audited console.
-- Legacy publisher-only allows remain visible, but do not grant sensitive reads
-- in the upgraded agent. Applied transactionally by db/migrate.js.
ALTER TABLE trusted_readers DROP CONSTRAINT trusted_readers_match_type_check;
ALTER TABLE trusted_readers ADD CONSTRAINT trusted_readers_match_type_check
  CHECK (match_type IN ('publisher','path','name','application'));
