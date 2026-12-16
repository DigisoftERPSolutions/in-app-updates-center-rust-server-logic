-- Over-the-air JS bundle updates served centrally (docs/central-updates-service.md in the app repo).
-- Phones POST /updates (tp=app_bundle | app_bundle_report | app_release) with site + cp;
-- the admin console uploads bundles, publishes / withdraws them, and pins a
-- rollback target. Every rollback, withdrawal and pin change carries a reason
-- and the admin's email (ota_events) for accountability.

-- One uploaded bundle (the same JS for every flavor).
CREATE TABLE IF NOT EXISTS ota_bundles (
    bundle_id        TEXT        PRIMARY KEY,           -- e.g. 20261204-0819-376161a
    git_commit       TEXT        NOT NULL DEFAULT '',
    notes            TEXT        NOT NULL DEFAULT '',
    mandatory        BOOLEAN     NOT NULL DEFAULT FALSE,
    size_bytes       BIGINT      NOT NULL,
    sha256           TEXT        NOT NULL,
    status           TEXT        NOT NULL DEFAULT 'draft'
                     CHECK (status IN ('draft', 'published', 'withdrawn')),
    all_companies    BOOLEAN     NOT NULL DEFAULT FALSE,
    uploaded_by      TEXT        NOT NULL DEFAULT '',
    built_at         TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at     TIMESTAMPTZ,
    published_by     TEXT,
    withdrawn_at     TIMESTAMPTZ,
    withdrawn_by     TEXT,
    withdrawn_reason TEXT
);

-- Signed manifest per flavor: the runtime a phone must match, and its signature.
CREATE TABLE IF NOT EXISTS ota_bundle_runtimes (
    bundle_id TEXT NOT NULL REFERENCES ota_bundles(bundle_id) ON DELETE CASCADE,
    flavor    TEXT NOT NULL,                             -- standard | card
    runtime   TEXT NOT NULL,
    key_id    TEXT NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (bundle_id, flavor)
);
CREATE INDEX IF NOT EXISTS idx_ota_bundle_runtimes_runtime ON ota_bundle_runtimes (runtime);

-- Companies a published bundle is offered to (ignored when all_companies).
CREATE TABLE IF NOT EXISTS ota_bundle_targets (
    bundle_id      TEXT NOT NULL REFERENCES ota_bundles(bundle_id) ON DELETE CASCADE,
    company_url    TEXT NOT NULL,                        -- lower-case, trailing '/'
    company_prefix TEXT NOT NULL,
    PRIMARY KEY (bundle_id, company_url, company_prefix)
);

-- Rollback / roll-forward pins. Active = cleared_at IS NULL.
-- company_url NULL = every company. bundle_id NULL = the APK's built-in bundle.
CREATE TABLE IF NOT EXISTS ota_pins (
    id             BIGSERIAL   PRIMARY KEY,
    company_url    TEXT,
    company_prefix TEXT,
    bundle_id      TEXT REFERENCES ota_bundles(bundle_id) ON DELETE SET NULL,
    built_in       BOOLEAN     NOT NULL DEFAULT FALSE,
    mandatory      BOOLEAN     NOT NULL DEFAULT FALSE,
    reason         TEXT        NOT NULL,
    set_by         TEXT        NOT NULL,
    set_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    cleared_at     TIMESTAMPTZ,
    cleared_by     TEXT,
    cleared_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_ota_pins_active ON ota_pins (company_url, company_prefix) WHERE cleared_at IS NULL;

-- What phones did (tp=app_bundle_report): downloaded / healthy / rolled_back / failed.
CREATE TABLE IF NOT EXISTS ota_reports (
    id             BIGSERIAL   PRIMARY KEY,
    bundle_id      TEXT        NOT NULL DEFAULT '',
    runtime        TEXT        NOT NULL DEFAULT '',
    status         TEXT        NOT NULL,
    message        TEXT        NOT NULL DEFAULT '',
    device_id      TEXT        NOT NULL DEFAULT '',
    version_code   TEXT        NOT NULL DEFAULT '',
    flavor         TEXT        NOT NULL DEFAULT '',
    company_url    TEXT        NOT NULL DEFAULT '',
    company_prefix TEXT        NOT NULL DEFAULT '',
    received_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ota_reports_bundle ON ota_reports (bundle_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_ota_reports_device ON ota_reports (device_id, received_at DESC);

-- Update checks (tp=app_bundle), one row per company + runtime + build + current bundle,
-- so the console can show the runtimes in the field and what phones are asking with.
CREATE TABLE IF NOT EXISTS ota_checks (
    company_url    TEXT        NOT NULL,
    company_prefix TEXT        NOT NULL,
    runtime        TEXT        NOT NULL,
    flavor         TEXT        NOT NULL DEFAULT '',
    version_code   TEXT        NOT NULL DEFAULT '',
    app_id         TEXT        NOT NULL DEFAULT '',
    current_bundle TEXT        NOT NULL DEFAULT '',
    checks         BIGINT      NOT NULL DEFAULT 1,
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (company_url, company_prefix, runtime, flavor, version_code, app_id, current_bundle)
);

-- Accountability: every console action on OTA, with who and why.
CREATE TABLE IF NOT EXISTS ota_events (
    id             BIGSERIAL   PRIMARY KEY,
    action         TEXT        NOT NULL,                 -- upload | publish | withdraw | rollback | clear_pin
    bundle_id      TEXT,
    company_url    TEXT,
    company_prefix TEXT,
    reason         TEXT        NOT NULL DEFAULT '',
    actor          TEXT        NOT NULL,
    details        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ota_events_at ON ota_events (at DESC);
