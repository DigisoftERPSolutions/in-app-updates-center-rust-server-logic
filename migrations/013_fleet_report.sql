-- Fleet report: which app line each phone runs and against which ERP.
-- app_line: 'v1' (main, app 3.x) | 'v2' (versionZwei, app 1.x). Older pings
-- have NULL and are classified by app_version's major number in the report.
ALTER TABLE app_pings ADD COLUMN IF NOT EXISTS app_line     TEXT;
ALTER TABLE app_pings ADD COLUMN IF NOT EXISTS backend      TEXT;   -- legacy | v2 (what the phone uses)
ALTER TABLE app_pings ADD COLUMN IF NOT EXISTS version_code TEXT;
ALTER TABLE app_pings ADD COLUMN IF NOT EXISTS flavor       TEXT;
ALTER TABLE app_pings ADD COLUMN IF NOT EXISTS bundle_id    TEXT;   -- OTA bundle running ('' = built-in)
CREATE INDEX IF NOT EXISTS idx_app_pings_pinged_at ON app_pings (pinged_at DESC);
CREATE INDEX IF NOT EXISTS idx_app_pings_device_latest ON app_pings (device_id, pinged_at DESC);

-- Backups of the configurator's own data (fleet.rs): one row per file written.
CREATE TABLE IF NOT EXISTS config_backups (
    id          BIGSERIAL   PRIMARY KEY,
    file_name   TEXT        NOT NULL UNIQUE,
    size_bytes  BIGINT      NOT NULL DEFAULT 0,
    sha256      TEXT        NOT NULL DEFAULT '',
    tables      JSONB       NOT NULL DEFAULT '{}'::jsonb,  -- table → row count
    trigger     TEXT        NOT NULL,                      -- nightly | manual
    actor       TEXT        NOT NULL DEFAULT '',
    status      TEXT        NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
    message     TEXT        NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);
