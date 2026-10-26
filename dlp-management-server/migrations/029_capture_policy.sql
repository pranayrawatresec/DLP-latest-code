-- Local settings remain authoritative until a policy author explicitly saves.
CREATE TABLE capture_policy (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id=1),
  policy JSONB NOT NULL DEFAULT '{"mode":"off","protected_paths":[],"poll_interval_ms":1000,"max_processes":512}'::jsonb,
  version BIGINT NOT NULL DEFAULT 1 CHECK (version>0),
  updated_by TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (jsonb_typeof(policy)='object'),
  CHECK (policy ?& ARRAY['mode','protected_paths','poll_interval_ms','max_processes']),
  CHECK (policy - ARRAY['mode','protected_paths','poll_interval_ms','max_processes']='{}'::jsonb),
  CHECK (jsonb_typeof(policy->'mode')='string' AND policy->>'mode' IN ('off','audit','enforce')),
  CHECK (jsonb_typeof(policy->'protected_paths')='array' AND jsonb_array_length(policy->'protected_paths')<=16),
  CHECK (policy->>'mode'='off' OR jsonb_array_length(policy->'protected_paths')>0),
  CHECK (jsonb_typeof(policy->'poll_interval_ms')='number' AND (policy->>'poll_interval_ms')::numeric BETWEEN 250 AND 5000 AND mod((policy->>'poll_interval_ms')::numeric,1)=0),
  CHECK (jsonb_typeof(policy->'max_processes')='number' AND (policy->>'max_processes')::numeric BETWEEN 1 AND 512 AND mod((policy->>'max_processes')::numeric,1)=0)
);
INSERT INTO capture_policy(id) VALUES(1);

CREATE TABLE agent_capture_status (
  agent_id UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  report JSONB NOT NULL CHECK (jsonb_typeof(report)='object'),
  received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
