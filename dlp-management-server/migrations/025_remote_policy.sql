-- Global, opt-in remote access admission policy. Metadata only. This migration
-- is applied by the normal migration runner, never by policy GET or PUT.
CREATE TABLE remote_policy (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  policy JSONB NOT NULL DEFAULT '{"mode":"off","admission":"deny_configured_tools","protected_paths":[],"tool_paths":[],"detect_known_tools":true,"lease_ms":15000}'::jsonb,
  version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
  updated_by TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (jsonb_typeof(policy) = 'object'),
  CHECK (policy ?& ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms']),
  CHECK (policy - ARRAY['mode','admission','protected_paths','tool_paths','detect_known_tools','lease_ms'] = '{}'::jsonb),
  CHECK (jsonb_typeof(policy->'mode') = 'string'),
  CHECK (jsonb_typeof(policy->'admission') = 'string'),
  CHECK (policy->>'mode' IN ('off','audit','enforce')),
  CHECK (policy->>'admission' = 'deny_configured_tools'),
  CHECK (jsonb_typeof(policy->'protected_paths') = 'array'),
  CHECK (jsonb_typeof(policy->'tool_paths') = 'array'),
  CHECK (jsonb_array_length(policy->'protected_paths') <= 16),
  CHECK (jsonb_array_length(policy->'tool_paths') <= 128),
  CHECK (policy->>'mode' = 'off' OR (jsonb_array_length(policy->'protected_paths') > 0 AND jsonb_array_length(policy->'tool_paths') > 0)),
  CHECK (jsonb_typeof(policy->'detect_known_tools') = 'boolean'),
  CHECK (jsonb_typeof(policy->'lease_ms') = 'number'),
  CHECK ((policy->>'lease_ms')::numeric BETWEEN 5000 AND 60000),
  CHECK (mod((policy->>'lease_ms')::numeric, 1) = 0)
);
INSERT INTO remote_policy (id) VALUES (1);
