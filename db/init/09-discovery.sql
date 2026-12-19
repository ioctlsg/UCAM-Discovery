-- Apply explicitly to existing installations before deploying API/worker.
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS profile TEXT NOT NULL DEFAULT 'quick'
    CHECK (profile IN ('quick', 'detailed'));
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS discovery_evidence JSONB;
ALTER TABLE ip_assets ADD COLUMN IF NOT EXISTS discovery_checked_at TIMESTAMPTZ;
ALTER TABLE asset_ports ADD COLUMN IF NOT EXISTS last_job_id BIGINT;
COMMENT ON COLUMN ip_assets.discovery_evidence IS 'Latest successful discovery evidence, profile and limitations; untrusted network observations, not authoritative identity.';
