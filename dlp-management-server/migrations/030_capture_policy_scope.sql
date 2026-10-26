-- Capture scope and the unclassified-read action.
--
-- 029 fixed the policy to four keys and demanded a protected folder for every
-- mode but off. The console now saves two more keys:
--   scope           'sensitivity' (every sensitive file, any location -- no
--                   folder list) | 'directories' (only the listed folders)
--   unknown_action  'allow' | 'block': what happens to a document with no
--                   classification yet under the sensitivity scope
-- so those constraints reject exactly what the console saves (it would answer
-- every Save with a 500).
--
-- EXPAND ONLY. The stored row is left as it is: a four-key row is still valid
-- (scope and unknown_action are optional here) and lib/capturePolicy.js reads a
-- row without them as 'directories' when it carries folders and 'sensitivity'
-- when it does not, with unknown_action 'allow'. Nothing is rewritten and the
-- version does not change, so no agent sees a different document for the same
-- version. New saves always carry all six keys (validatePolicy requires them).
--
-- Rollback: re-create the 029 constraints. That is only possible while no row
-- uses scope/unknown_action or an empty folder list under an active mode.
--
-- The 029 CHECKs were unnamed, so their generated names differ by server
-- version; drop whatever CHECKs exist, then add the complete named set.
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint
           WHERE conrelid = 'capture_policy'::regclass AND contype = 'c' LOOP
    EXECUTE format('ALTER TABLE capture_policy DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE capture_policy
  ADD CONSTRAINT capture_policy_id_check CHECK (id = 1),
  ADD CONSTRAINT capture_policy_version_check CHECK (version > 0),
  ADD CONSTRAINT capture_policy_is_object CHECK (jsonb_typeof(policy) = 'object'),
  -- The four original keys stay mandatory; the two new ones are optional so a
  -- row written before this migration remains valid.
  ADD CONSTRAINT capture_policy_required_keys
    CHECK (policy ?& ARRAY['mode','protected_paths','poll_interval_ms','max_processes']),
  ADD CONSTRAINT capture_policy_allowed_keys
    CHECK (policy - ARRAY['mode','scope','protected_paths','unknown_action','poll_interval_ms','max_processes'] = '{}'::jsonb),
  ADD CONSTRAINT capture_policy_mode
    CHECK (jsonb_typeof(policy->'mode') = 'string' AND policy->>'mode' IN ('off','audit','enforce')),
  ADD CONSTRAINT capture_policy_scope
    CHECK (NOT (policy ? 'scope')
           OR (jsonb_typeof(policy->'scope') = 'string' AND policy->>'scope' IN ('sensitivity','directories'))),
  ADD CONSTRAINT capture_policy_unknown_action
    CHECK (NOT (policy ? 'unknown_action')
           OR (jsonb_typeof(policy->'unknown_action') = 'string' AND policy->>'unknown_action' IN ('allow','block'))),
  ADD CONSTRAINT capture_policy_paths_shape
    CHECK (jsonb_typeof(policy->'protected_paths') = 'array' AND jsonb_array_length(policy->'protected_paths') <= 16),
  -- Sensitivity scope covers every file, so a folder list there only misleads and
  -- the agent rejects the pair. Any other scope (including a row with none, which
  -- means folders) needs a folder unless capture is off.
  ADD CONSTRAINT capture_policy_scope_paths
    CHECK (CASE WHEN policy->>'scope' = 'sensitivity' THEN jsonb_array_length(policy->'protected_paths') = 0
                WHEN policy->>'mode' = 'off' THEN true
                ELSE jsonb_array_length(policy->'protected_paths') > 0 END),
  ADD CONSTRAINT capture_policy_poll_interval
    CHECK (jsonb_typeof(policy->'poll_interval_ms') = 'number'
           AND (policy->>'poll_interval_ms')::numeric BETWEEN 250 AND 5000
           AND mod((policy->>'poll_interval_ms')::numeric, 1) = 0),
  ADD CONSTRAINT capture_policy_max_processes
    CHECK (jsonb_typeof(policy->'max_processes') = 'number'
           AND (policy->>'max_processes')::numeric BETWEEN 1 AND 512
           AND mod((policy->>'max_processes')::numeric, 1) = 0);
