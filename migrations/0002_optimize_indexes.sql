-- Drop redundant single-column email index (covered by UNIQUE(email, app) leftmost prefix)
DROP INDEX IF EXISTS idx_users_email;

-- Optimize 24h and multi-day dashboard analytics range scans on audit_logs
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at_action ON audit_logs(created_at, action);
