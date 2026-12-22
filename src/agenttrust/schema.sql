CREATE TABLE IF NOT EXISTS users (
  id         text PRIMARY KEY,
  name       text NOT NULL,
  role       text NOT NULL CHECK (role IN ('admin', 'approver', 'auditor')),
  groups     text[] NOT NULL DEFAULT '{}',   -- approval labels this person may sign for
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS actions (
  name         text PRIMARY KEY,
  kind         text NOT NULL CHECK (kind IN ('read', 'write', 'sensitive')),
  description  text NOT NULL DEFAULT '',
  redact       text[] NOT NULL DEFAULT '{}',  -- argument names never stored or shown to policy
  amount_field text                            -- argument that counts toward daily amount limits
);

CREATE TABLE IF NOT EXISTS agents (
  id            text PRIMARY KEY,
  name          text NOT NULL,
  owner         text NOT NULL,
  purpose       text NOT NULL,
  environment   text NOT NULL,
  tier          text NOT NULL DEFAULT 'untrusted' CHECK (tier IN ('untrusted', 'supervised', 'trusted')),
  allowed_tools text[] NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_keys (
  key_hash   text PRIMARY KEY,
  agent_id   text NOT NULL REFERENCES agents(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS policy_versions (
  version    integer PRIMARY KEY,
  text       text NOT NULL,
  sha256     text NOT NULL,
  note       text NOT NULL DEFAULT '',
  author     text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS decisions (
  id             text PRIMARY KEY,
  agent_id       text NOT NULL REFERENCES agents(id),
  action         text NOT NULL,
  resource       text NOT NULL,
  args_hash      text NOT NULL,
  input          json NOT NULL,    -- exactly what policy saw, after redaction. json keeps 1.0 as 1.0
  policy_version integer NOT NULL REFERENCES policy_versions(version),
  result         text NOT NULL CHECK (result IN ('allow', 'deny', 'hold')),
  rules          text[] NOT NULL,
  reason         text NOT NULL,
  shadow         json,             -- what log-only rules would have done
  trace_id       text,
  state          text NOT NULL CHECK (state IN
                   ('allowed', 'denied', 'pending', 'approved', 'rejected', 'redeemed', 'cancelled', 'expired')),
  labels         text[] NOT NULL DEFAULT '{}',
  expires_at     timestamptz,
  outcome        text CHECK (outcome IN ('success', 'error')),
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS decisions_agent ON decisions (agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS decisions_created ON decisions (created_at DESC);
CREATE INDEX IF NOT EXISTS decisions_open ON decisions (state) WHERE state IN ('pending', 'approved');

CREATE TABLE IF NOT EXISTS approvals (
  decision_id text NOT NULL REFERENCES decisions(id),
  label       text NOT NULL,
  user_id     text NOT NULL REFERENCES users(id),
  approved    boolean NOT NULL,
  reason      text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (decision_id, label)
);

CREATE TABLE IF NOT EXISTS usage_daily (
  agent_id text NOT NULL REFERENCES agents(id),
  action   text NOT NULL,
  day      date NOT NULL,
  calls    bigint NOT NULL DEFAULT 0,
  amount   numeric NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_id, action, day)
);

-- content is stored as text, so the hashed bytes are exactly the stored bytes.
CREATE TABLE IF NOT EXISTS audit_log (
  seq          bigint PRIMARY KEY,
  subject      text NOT NULL,
  event        text NOT NULL,
  content      text NOT NULL,
  content_hash text NOT NULL,
  prev_hash    text NOT NULL,
  hash         text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_subject ON audit_log (subject, seq);

-- One row that every append locks, which keeps the chain in a single order.
CREATE TABLE IF NOT EXISTS audit_head (
  only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  seq      bigint NOT NULL,
  hash     text NOT NULL
);
INSERT INTO audit_head (seq, hash) VALUES (0, repeat('0', 64)) ON CONFLICT DO NOTHING;

-- This stops accidents. The hash chain is what exposes someone who removes it.
CREATE OR REPLACE FUNCTION audit_log_is_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE OR REPLACE TRIGGER audit_log_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_is_append_only();
