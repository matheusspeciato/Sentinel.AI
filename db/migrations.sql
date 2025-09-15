-- Sentinel.AI Database Migrations
-- Version-controlled database schema changes

-- Migration 001: Initial Schema
-- Created: 2023-12-07
-- Description: Initial database schema with core entities

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Create versioning table for migrations
CREATE TABLE IF NOT EXISTS schema_migrations (
    version VARCHAR(20) PRIMARY KEY,
    description TEXT,
    executed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    checksum VARCHAR(64)
);

-- Migration 001: Core entities
INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('001', 'Initial schema with core entities', 'a1b2c3d4e5f6') 
ON CONFLICT (version) DO NOTHING;

-- Migration 002: Enhanced security features
-- Created: 2023-12-07
-- Description: Add enhanced security features and audit trails

-- Add password policies table
CREATE TABLE IF NOT EXISTS password_policies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    min_length INTEGER DEFAULT 8,
    require_uppercase BOOLEAN DEFAULT true,
    require_lowercase BOOLEAN DEFAULT true,
    require_numbers BOOLEAN DEFAULT true,
    require_special_chars BOOLEAN DEFAULT true,
    max_age_days INTEGER DEFAULT 90,
    remember_count INTEGER DEFAULT 5,
    lockout_attempts INTEGER DEFAULT 5,
    lockout_duration_minutes INTEGER DEFAULT 30,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Add session management
CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token VARCHAR(255) UNIQUE NOT NULL,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_accessed TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT true
);

-- Add API keys table
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    key_hash VARCHAR(255) NOT NULL,
    key_prefix VARCHAR(20) NOT NULL,
    permissions JSONB DEFAULT '{}',
    rate_limit INTEGER DEFAULT 1000,
    rate_window_minutes INTEGER DEFAULT 60,
    enabled BOOLEAN DEFAULT true,
    last_used TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE
);

-- Add indexes for performance
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_token ON user_sessions(session_token);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('002', 'Enhanced security features and audit trails', 'b2c3d4e5f6a7') 
ON CONFLICT (version) DO NOTHING;

-- Migration 003: Performance optimizations
-- Created: 2023-12-07
-- Description: Add performance optimizations and materialized views

-- Create materialized view for dashboard metrics
CREATE MATERIALIZED VIEW IF NOT EXISTS dashboard_metrics AS
SELECT 
    (SELECT COUNT(*) FROM assets WHERE status = 'active') as active_assets,
    (SELECT COUNT(*) FROM findings WHERE status = 'new') as new_findings,
    (SELECT COUNT(*) FROM findings WHERE severity = 'critical') as critical_findings,
    (SELECT COUNT(*) FROM findings WHERE severity = 'high') as high_findings,
    (SELECT COUNT(*) FROM scans WHERE status = 'running') as running_scans,
    (SELECT AVG(overall_risk) FROM risk_assessments WHERE calculated_at > CURRENT_TIMESTAMP - INTERVAL '30 days') as avg_risk_score,
    CURRENT_TIMESTAMP as last_updated;

-- Create refresh function
CREATE OR REPLACE FUNCTION refresh_dashboard_metrics()
RETURNS void AS $$
BEGIN
    REFRESH MATERIALIZED VIEW dashboard_metrics;
END;
$$ LANGUAGE plpgsql;

-- Add partitioning for audit logs (by month)
CREATE TABLE IF NOT EXISTS audit_logs_template (
    LIKE audit_logs INCLUDING ALL
);

-- Create partition for current month
DO $$
DECLARE
    partition_name TEXT;
    start_date DATE;
    end_date DATE;
BEGIN
    start_date := date_trunc('month', CURRENT_DATE);
    end_date := start_date + INTERVAL '1 month';
    partition_name := 'audit_logs_' || to_char(start_date, 'YYYY_MM');
    
    EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)', 
                   partition_name, start_date, end_date);
END $$;

-- Add compression for old evidence
CREATE TABLE IF NOT EXISTS evidence_archive (
    id UUID PRIMARY KEY,
    original_evidence_id UUID,
    archived_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    compressed_data BYTEA,
    compression_algorithm VARCHAR(20) DEFAULT 'gzip'
);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('003', 'Performance optimizations and materialized views', 'c3d4e5f6a7b8') 
ON CONFLICT (version) DO NOTHING;

-- Migration 004: Advanced compliance features
-- Created: 2023-12-07
-- Description: Enhanced compliance tracking and reporting

-- Add compliance reports table
CREATE TABLE IF NOT EXISTS compliance_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    framework_id UUID NOT NULL REFERENCES compliance_frameworks(id),
    report_type VARCHAR(50) NOT NULL CHECK (report_type IN ('assessment', 'gap_analysis', 'remediation_plan')),
    scope JSONB DEFAULT '{}', -- Assets, date ranges, etc.
    status VARCHAR(20) DEFAULT 'draft' CHECK (status IN ('draft', 'in_progress', 'completed', 'published')),
    results JSONB DEFAULT '{}',
    recommendations TEXT[],
    executive_summary TEXT,
    technical_details JSONB DEFAULT '{}',
    generated_by UUID REFERENCES users(id),
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    published_at TIMESTAMP WITH TIME ZONE
);

-- Add compliance evidence linking
CREATE TABLE IF NOT EXISTS compliance_evidence (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    control_id UUID NOT NULL REFERENCES compliance_controls(id),
    evidence_id UUID NOT NULL REFERENCES evidence(id),
    evidence_type VARCHAR(50) NOT NULL,
    assessment_result VARCHAR(20) CHECK (assessment_result IN ('pass', 'fail', 'partial', 'not_tested')),
    assessor_notes TEXT,
    assessment_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    next_assessment_date DATE
);

-- Add compliance timeline tracking
CREATE TABLE IF NOT EXISTS compliance_timeline (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    control_id UUID NOT NULL REFERENCES compliance_controls(id),
    status_change VARCHAR(50) NOT NULL,
    previous_status VARCHAR(30),
    new_status VARCHAR(30),
    change_reason TEXT,
    changed_by UUID REFERENCES users(id),
    changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('004', 'Advanced compliance features', 'd4e5f6a7b8c9') 
ON CONFLICT (version) DO NOTHING;

-- Migration 005: Enhanced plugin system
-- Created: 2023-12-07
-- Description: Plugin registry and configuration management

-- Add plugin registry
CREATE TABLE IF NOT EXISTS plugins (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL,
    version VARCHAR(20) NOT NULL,
    description TEXT,
    category VARCHAR(50) NOT NULL,
    supported_asset_types TEXT[],
    configuration_schema JSONB DEFAULT '{}',
    enabled BOOLEAN DEFAULT true,
    installed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Add plugin configurations
CREATE TABLE IF NOT EXISTS plugin_configurations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    plugin_id UUID NOT NULL REFERENCES plugins(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    configuration JSONB NOT NULL DEFAULT '{}',
    is_default BOOLEAN DEFAULT false,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Add plugin execution history
CREATE TABLE IF NOT EXISTS plugin_executions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    plugin_id UUID NOT NULL REFERENCES plugins(id),
    scan_id UUID REFERENCES scans(id),
    configuration_id UUID REFERENCES plugin_configurations(id),
    status VARCHAR(20) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'timeout')),
    execution_time_ms INTEGER,
    memory_usage_mb INTEGER,
    output JSONB DEFAULT '{}',
    error_message TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE
);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('005', 'Enhanced plugin system', 'e5f6a7b8c9d0') 
ON CONFLICT (version) DO NOTHING;

-- Migration 006: Advanced reporting and analytics
-- Created: 2023-12-07
-- Description: Enhanced reporting capabilities and analytics

-- Add report templates
CREATE TABLE IF NOT EXISTS report_templates (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    description TEXT,
    template_type VARCHAR(50) NOT NULL CHECK (template_type IN ('executive', 'technical', 'compliance', 'trend_analysis')),
    format VARCHAR(20) NOT NULL CHECK (format IN ('pdf', 'html', 'csv', 'json', 'sarif')),
    template_data JSONB NOT NULL DEFAULT '{}',
    is_default BOOLEAN DEFAULT false,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Add generated reports tracking
CREATE TABLE IF NOT EXISTS generated_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    template_id UUID REFERENCES report_templates(id),
    title VARCHAR(255) NOT NULL,
    description TEXT,
    format VARCHAR(20) NOT NULL,
    scope JSONB DEFAULT '{}', -- Assets, date ranges, filters
    file_path TEXT,
    file_size BIGINT,
    generation_time_ms INTEGER,
    status VARCHAR(20) DEFAULT 'generating' CHECK (status IN ('generating', 'completed', 'failed')),
    error_message TEXT,
    generated_by UUID REFERENCES users(id),
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    downloaded_count INTEGER DEFAULT 0
);

-- Add trend analysis data
CREATE TABLE IF NOT EXISTS security_trends (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    metric_type VARCHAR(50) NOT NULL,
    metric_value DECIMAL(10,2) NOT NULL,
    asset_id UUID REFERENCES assets(id),
    time_period VARCHAR(20) NOT NULL CHECK (time_period IN ('daily', 'weekly', 'monthly')),
    recorded_date DATE NOT NULL,
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for analytics queries
CREATE INDEX IF NOT EXISTS idx_security_trends_metric_type ON security_trends(metric_type);
CREATE INDEX IF NOT EXISTS idx_security_trends_recorded_date ON security_trends(recorded_date);
CREATE INDEX IF NOT EXISTS idx_security_trends_asset_id ON security_trends(asset_id);
CREATE INDEX IF NOT EXISTS idx_generated_reports_generated_by ON generated_reports(generated_by);
CREATE INDEX IF NOT EXISTS idx_generated_reports_created_at ON generated_reports(generated_at);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('006', 'Advanced reporting and analytics', 'f6a7b8c9d0e1') 
ON CONFLICT (version) DO NOTHING;

-- Migration 007: Integration and webhook enhancements
-- Created: 2023-12-07
-- Description: Enhanced integration capabilities and webhook system

-- Add integration configurations
CREATE TABLE IF NOT EXISTS integrations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    type VARCHAR(50) NOT NULL CHECK (type IN ('slack', 'jira', 'servicenow', 'email', 'siem', 'custom')),
    configuration JSONB NOT NULL DEFAULT '{}',
    enabled BOOLEAN DEFAULT true,
    last_sync TIMESTAMP WITH TIME ZONE,
    sync_frequency_minutes INTEGER DEFAULT 60,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Add webhook delivery attempts
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    webhook_id UUID NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type VARCHAR(100) NOT NULL,
    payload JSONB NOT NULL,
    response_status INTEGER,
    response_body TEXT,
    response_headers JSONB DEFAULT '{}',
    delivery_time_ms INTEGER,
    attempt_number INTEGER DEFAULT 1,
    delivered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    next_retry_at TIMESTAMP WITH TIME ZONE
);

-- Add external system references
CREATE TABLE IF NOT EXISTS external_references (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    local_resource_type VARCHAR(50) NOT NULL,
    local_resource_id UUID NOT NULL,
    external_system VARCHAR(50) NOT NULL,
    external_id VARCHAR(255) NOT NULL,
    external_url TEXT,
    sync_status VARCHAR(20) DEFAULT 'synced' CHECK (sync_status IN ('synced', 'pending', 'failed', 'conflict')),
    last_sync TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    metadata JSONB DEFAULT '{}'
);

INSERT INTO schema_migrations (version, description, checksum) 
VALUES ('007', 'Integration and webhook enhancements', 'a7b8c9d0e1f2') 
ON CONFLICT (version) DO NOTHING;

-- Create function to get current schema version
CREATE OR REPLACE FUNCTION get_schema_version()
RETURNS VARCHAR(20) AS $$
BEGIN
    RETURN (SELECT version FROM schema_migrations ORDER BY executed_at DESC LIMIT 1);
END;
$$ LANGUAGE plpgsql;

-- Create function to check if migration exists
CREATE OR REPLACE FUNCTION migration_exists(migration_version VARCHAR(20))
RETURNS BOOLEAN AS $$
BEGIN
    RETURN EXISTS (SELECT 1 FROM schema_migrations WHERE version = migration_version);
END;
$$ LANGUAGE plpgsql;

-- Create maintenance procedures
CREATE OR REPLACE FUNCTION cleanup_old_audit_logs(retention_days INTEGER DEFAULT 365)
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM audit_logs 
    WHERE created_at < CURRENT_TIMESTAMP - (retention_days || ' days')::INTERVAL;
    
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    
    INSERT INTO system_logs (level, message, component, metadata)
    VALUES ('info', 'Cleaned up old audit logs', 'maintenance', 
            json_build_object('deleted_count', deleted_count, 'retention_days', retention_days));
    
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION archive_old_evidence(retention_days INTEGER DEFAULT 1095)
RETURNS INTEGER AS $$
DECLARE
    archived_count INTEGER;
BEGIN
    -- Move old evidence to archive table
    INSERT INTO evidence_archive (original_evidence_id, compressed_data)
    SELECT id, convert_to(description, 'UTF8') -- Simplified compression
    FROM evidence 
    WHERE created_at < CURRENT_TIMESTAMP - (retention_days || ' days')::INTERVAL
    AND id NOT IN (SELECT original_evidence_id FROM evidence_archive WHERE original_evidence_id IS NOT NULL);
    
    GET DIAGNOSTICS archived_count = ROW_COUNT;
    
    INSERT INTO system_logs (level, message, component, metadata)
    VALUES ('info', 'Archived old evidence', 'maintenance', 
            json_build_object('archived_count', archived_count, 'retention_days', retention_days));
    
    RETURN archived_count;
END;
$$ LANGUAGE plpgsql;

-- Create index maintenance function
CREATE OR REPLACE FUNCTION reindex_tables()
RETURNS void AS $$
DECLARE
    table_name TEXT;
BEGIN
    FOR table_name IN 
        SELECT tablename FROM pg_tables 
        WHERE schemaname = 'public' 
        AND tablename IN ('assets', 'findings', 'scans', 'audit_logs', 'evidence')
    LOOP
        EXECUTE 'REINDEX TABLE ' || table_name;
    END LOOP;
    
    INSERT INTO system_logs (level, message, component)
    VALUES ('info', 'Completed table reindexing', 'maintenance');
END;
$$ LANGUAGE plpgsql;

COMMIT;