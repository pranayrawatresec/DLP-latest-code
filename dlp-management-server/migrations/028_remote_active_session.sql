-- Schema only. Missing trigger retains running_host semantics. Preserve every
-- existing policy, version, author, timestamp and column default; opt-in occurs
-- through an explicit versioned policy save, never through this migration.
ALTER TABLE remote_policy DROP CONSTRAINT remote_policy_document_check;
ALTER TABLE remote_policy ADD CONSTRAINT remote_policy_document_check CHECK (COALESCE(
  jsonb_typeof(policy)='object'
  AND policy ?& ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms','scope','unknown_action']
  AND policy - ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms','scope','unknown_action','trigger']='{}'::jsonb
  AND jsonb_typeof(policy->'mode')='string' AND policy->>'mode' IN ('off','audit','enforce')
  AND jsonb_typeof(policy->'admission')='string' AND policy->>'admission' IN ('deny_configured_tools','allow_connections')
  AND (NOT policy ? 'trigger' OR (jsonb_typeof(policy->'trigger')='string' AND policy->>'trigger' IN ('running_host','active_session')))
  AND (COALESCE(policy->>'trigger','running_host')<>'active_session' OR policy->>'admission'='allow_connections')
  AND jsonb_typeof(policy->'scope')='string' AND policy->>'scope' IN ('selected_directories','all_supported_files')
  AND jsonb_typeof(policy->'unknown_action')='string' AND policy->>'unknown_action' IN ('block','audit')
  AND CASE WHEN jsonb_typeof(policy->'protected_paths')='array' AND jsonb_typeof(policy->'tool_paths')='array' THEN
    jsonb_array_length(policy->'protected_paths')<=16 AND jsonb_array_length(policy->'tool_paths')<=128
    AND (policy->>'mode'='off' OR ((jsonb_array_length(policy->'tool_paths')>0
      OR (policy->>'admission'='allow_connections' AND policy->'detect_known_tools'='true'::jsonb))
      AND (policy->>'scope'='all_supported_files' OR jsonb_array_length(policy->'protected_paths')>0)))
    ELSE false END
  AND jsonb_typeof(policy->'detect_known_tools')='boolean'
  AND CASE WHEN jsonb_typeof(policy->'lease_ms')='number' THEN
    (policy->>'lease_ms')::numeric BETWEEN 5000 AND 60000
    AND mod((policy->>'lease_ms')::numeric,1)=0
    ELSE false END,
  false
));
