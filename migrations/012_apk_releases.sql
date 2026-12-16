-- APK releases served centrally by /updates tp=app_release (versionZwei phones,
-- old-ERP and new-ERP companies alike). Each row is one signed APK file
-- (flavor x ABI); the build machine signs a manifest per APK (scripts/ota-sign.cjs apk).
-- Publish / withdraw carry the admin's email; withdraw needs a reason (ota_events).
CREATE TABLE IF NOT EXISTS apk_releases (
    id               BIGSERIAL   PRIMARY KEY,
    package_name     TEXT        NOT NULL,
    version_code     INTEGER     NOT NULL,
    version_name     TEXT        NOT NULL DEFAULT '',
    flavor           TEXT        NOT NULL,                 -- standard | card
    abi              TEXT        NOT NULL,                 -- arm64-v8a | armeabi-v7a | universal
    runtime          TEXT        NOT NULL DEFAULT '',      -- OTA runtime baked into this APK
    size_bytes       BIGINT      NOT NULL,
    sha256           TEXT        NOT NULL,
    git_commit       TEXT        NOT NULL DEFAULT '',
    built_at         TEXT        NOT NULL DEFAULT '',
    key_id           TEXT        NOT NULL,
    signature        TEXT        NOT NULL,
    message          TEXT        NOT NULL DEFAULT '',      -- short headline in the update sheet
    notes            TEXT        NOT NULL DEFAULT '',
    status           TEXT        NOT NULL DEFAULT 'draft'
                     CHECK (status IN ('draft', 'published', 'withdrawn')),
    all_companies    BOOLEAN     NOT NULL DEFAULT FALSE,
    uploaded_by      TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at     TIMESTAMPTZ,
    published_by     TEXT,
    withdrawn_at     TIMESTAMPTZ,
    withdrawn_by     TEXT,
    withdrawn_reason TEXT,
    UNIQUE (package_name, flavor, abi, version_code)
);
CREATE INDEX IF NOT EXISTS idx_apk_releases_offer ON apk_releases (status, package_name, flavor, version_code DESC);

CREATE TABLE IF NOT EXISTS apk_release_targets (
    release_id     BIGINT NOT NULL REFERENCES apk_releases(id) ON DELETE CASCADE,
    company_url    TEXT   NOT NULL,                          -- lower-case, trailing '/'
    company_prefix TEXT   NOT NULL,
    PRIMARY KEY (release_id, company_url, company_prefix)
);

-- Every phone that checks for updates (tp=app_release / app_bundle with device_id):
-- the APK and JS bundle it runs now, so the console shows who is on the latest.
CREATE TABLE IF NOT EXISTS update_devices (
    device_id          TEXT        PRIMARY KEY,
    company_url        TEXT        NOT NULL DEFAULT '',
    company_prefix     TEXT        NOT NULL DEFAULT '',
    app_id             TEXT        NOT NULL DEFAULT '',
    flavor             TEXT        NOT NULL DEFAULT '',
    abi                TEXT        NOT NULL DEFAULT '',
    version_code       INTEGER     NOT NULL DEFAULT 0,
    version_name       TEXT        NOT NULL DEFAULT '',
    runtime            TEXT        NOT NULL DEFAULT '',
    bundle_id          TEXT        NOT NULL DEFAULT '',   -- JS bundle running ('' = the APK's own)
    user_name          TEXT        NOT NULL DEFAULT '',
    model              TEXT        NOT NULL DEFAULT '',
    first_seen         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    apk_changed_at     TIMESTAMPTZ,
    bundle_changed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_update_devices_company ON update_devices (company_url, company_prefix);

-- What phones did with APK offers (tp=app_release_report), plus "installed" rows
-- the server adds when a phone first checks in on a newer version_code.
CREATE TABLE IF NOT EXISTS apk_reports (
    id                BIGSERIAL   PRIMARY KEY,
    device_id         TEXT        NOT NULL DEFAULT '',
    status            TEXT        NOT NULL,              -- downloaded | install_started | installed | failed
    message           TEXT        NOT NULL DEFAULT '',
    from_version_code INTEGER     NOT NULL DEFAULT 0,
    to_version_code   INTEGER     NOT NULL DEFAULT 0,
    flavor            TEXT        NOT NULL DEFAULT '',
    company_url       TEXT        NOT NULL DEFAULT '',
    company_prefix    TEXT        NOT NULL DEFAULT '',
    received_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_apk_reports_device ON apk_reports (device_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_apk_reports_version ON apk_reports (to_version_code, received_at DESC);
