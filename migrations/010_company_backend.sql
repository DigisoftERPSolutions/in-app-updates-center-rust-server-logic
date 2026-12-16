-- Which ERP a company's mobile app talks to.
--   'legacy' : the old ERP (old process.php replies + configurator.digerp.com settings)
--   'v2'     : the new ERP (envelope replies + tp=app_bootstrap / roles v=2 settings)
--   NULL     : not set; the app detects it itself (new ERP answers tp=app_bootstrap).
-- Read by the app through the public GET /company-backend lookup.
ALTER TABLE companies
    ADD COLUMN IF NOT EXISTS backend TEXT
    CHECK (backend IS NULL OR backend IN ('legacy', 'v2'));
