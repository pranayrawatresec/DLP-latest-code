-- Capture containment: how an Enforce endpoint treats screen capture while a
-- sensitive file is open.
--
--   session_deny      (default, the behaviour before this migration) every
--                     capture call of every hooked process in the user's session
--                     is refused for as long as a sensitive reader runs.
--   window_exclusion  the reader's own windows are hidden from capture by
--                     Windows; other applications (Meet, Teams, Zoom) can share
--                     the screen. A session is still denied wholesale while a
--                     reader's exclusion is NOT confirmed.
--
-- EXPAND ONLY. The key is optional in the stored row: a row without it means
-- session_deny, lib/capturePolicy.js reads it that way and nothing is
-- rewritten, so the version (and every agent's cached document) is unchanged.
-- New saves always carry all seven keys.
--
-- Rollback: re-create capture_policy_allowed_keys without 'containment'. That is
-- only possible while no row carries the key (set it back to session_deny and
-- remove the key, or run: update capture_policy set policy = policy - 'containment').
ALTER TABLE capture_policy
  DROP CONSTRAINT capture_policy_allowed_keys,
  ADD CONSTRAINT capture_policy_allowed_keys
    CHECK (policy - ARRAY['mode','scope','protected_paths','unknown_action','containment','poll_interval_ms','max_processes'] = '{}'::jsonb),
  ADD CONSTRAINT capture_policy_containment
    CHECK (NOT (policy ? 'containment')
           OR (jsonb_typeof(policy->'containment') = 'string' AND policy->>'containment' IN ('session_deny','window_exclusion')));
