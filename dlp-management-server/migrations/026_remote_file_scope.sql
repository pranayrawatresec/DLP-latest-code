-- Scope is explicit. An absent folder list must never mean a silently disabled
-- read boundary. Preserve existing authored policies as selected directories;
-- only the untouched Off seed adopts all-files as its future default.
DO $$
DECLARE item record; policy_column smallint;
BEGIN
  SELECT attnum INTO policy_column FROM pg_attribute
    WHERE attrelid = 'remote_policy'::regclass AND attname = 'policy';
  FOR item IN SELECT conname FROM pg_constraint
    WHERE conrelid = 'remote_policy'::regclass AND contype = 'c'
      AND policy_column = ANY(conkey)
  LOOP
    EXECUTE format('ALTER TABLE remote_policy DROP CONSTRAINT %I', item.conname);
  END LOOP;
END $$;

UPDATE remote_policy SET policy = policy || jsonb_build_object(
  'scope', CASE WHEN version=1 AND updated_by IS NULL AND policy->>'mode'='off'
    AND policy->'protected_paths'='[]'::jsonb AND policy->'tool_paths'='[]'::jsonb
    THEN 'all_supported_files' ELSE 'selected_directories' END,
  'unknown_action', 'block'),
  version=version+1, updated_at=now();

ALTER TABLE remote_policy ALTER COLUMN policy SET DEFAULT
  '{"mode":"off","admission":"deny_configured_tools","protected_paths":[],"tool_paths":[],"detect_known_tools":true,"lease_ms":15000,"scope":"all_supported_files","unknown_action":"block"}'::jsonb;

ALTER TABLE remote_policy ADD CONSTRAINT remote_policy_document_check CHECK (
  jsonb_typeof(policy)='object'
  AND policy ?& ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms','scope','unknown_action']
  AND policy - ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms','scope','unknown_action']='{}'::jsonb
  AND jsonb_typeof(policy->'mode')='string' AND policy->>'mode' IN ('off','audit','enforce')
  AND jsonb_typeof(policy->'admission')='string' AND policy->>'admission'='deny_configured_tools'
  AND jsonb_typeof(policy->'scope')='string' AND policy->>'scope' IN ('selected_directories','all_supported_files')
  AND jsonb_typeof(policy->'unknown_action')='string' AND policy->>'unknown_action' IN ('block','audit')
  AND jsonb_typeof(policy->'protected_paths')='array' AND jsonb_array_length(policy->'protected_paths')<=16
  AND jsonb_typeof(policy->'tool_paths')='array' AND jsonb_array_length(policy->'tool_paths')<=128
  AND (policy->>'mode'='off' OR (jsonb_array_length(policy->'tool_paths')>0
    AND (policy->>'scope'='all_supported_files' OR jsonb_array_length(policy->'protected_paths')>0)))
  AND jsonb_typeof(policy->'detect_known_tools')='boolean'
  AND jsonb_typeof(policy->'lease_ms')='number'
  AND (policy->>'lease_ms')::numeric BETWEEN 5000 AND 60000
  AND mod((policy->>'lease_ms')::numeric,1)=0
);
