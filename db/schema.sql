CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS workers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(80) NOT NULL,
  base_url TEXT NOT NULL,
  api_secret_enc TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS connection_requests (
  id UUID PRIMARY KEY,
  worker_id UUID NOT NULL REFERENCES workers(id),
  worker_request_id VARCHAR(80) NOT NULL,
  phone_number VARCHAR(20) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'queued',
  error_message VARCHAR(300),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_workers_enabled ON workers(enabled);
CREATE INDEX IF NOT EXISTS idx_connection_requests_created ON connection_requests(created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_phone_number
  ON connection_requests(phone_number)
  WHERE status NOT IN ('failed','disconnected','session_expired','expired');
