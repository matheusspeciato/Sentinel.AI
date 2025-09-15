-- Sentinel.AI Database Schema
-- PostgreSQL initialization script for complete database structure

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- CORE ENTITIES
-- ============================================================

-- Assets table - Systems under security assessment
CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL CHECK (type IN ('web', 'api', 'network', 'mobile', 'cloud', 'infrastructure')),
    url TEXT,
    description TEXT,
    status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'archived', 'scanning')),
    priority VARCHAR(20) DEFAULT 'medium' CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    tags TEXT[],
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100),
    updated_by VARCHAR(100)
);

-- Findings table - Security issues discovered
CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id UUID,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence VARCHAR(20) DEFAULT 'medium' CHECK (confidence IN ('high', 'medium', 'low')),
    status VARCHAR(30) DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive', 'risk_accepted')),
    cvss_score DECIMAL(3,1) CHECK (cvss_score >= 0 AND cvss_score <= 10),
    cvss_vector VARCHAR(100),
    cwe_id VARCHAR(20),
    owasp_category VARCHAR(50),
    scanner VARCHAR(100),
    location JSONB DEFAULT '{}', -- URL, parameter, line number, etc.
    evidence JSONB DEFAULT '[]', -- Array of evidence objects
    remediation TEXT,
    references TEXT[],
    sarif_data JSONB DEFAULT '{}',
    risk_score DECIMAL(4,2),
    business_impact VARCHAR(20) CHECK (business_impact IN ('critical', 'high', 'medium', 'low', 'none')),
    exploitability VARCHAR(20) CHECK (exploitability IN ('high', 'medium', 'low', 'none')),
    assigned_to VARCHAR(100),
    due_date DATE,
    resolved_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100),
    updated_by VARCHAR(100)
);

-- Scans table - Security assessment executions
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_type VARCHAR(100) NOT NULL,
    status VARCHAR(20) DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    configuration JSONB DEFAULT '{}',
    results JSONB DEFAULT '{}',
    statistics JSONB DEFAULT '{}', -- scan duration, findings count, etc.
    error_message TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    scheduled_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100)
);

-- Users table - System users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    role VARCHAR(50) NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin', 'manager', 'analyst', 'viewer')),
    status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'locked')),
    last_login TIMESTAMP WITH TIME ZONE,
    password_changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    preferences JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- RISK AND COMPLIANCE
-- ============================================================

-- Risk assessments table
CREATE TABLE IF NOT EXISTS risk_assessments (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    overall_risk DECIMAL(4,2) NOT NULL CHECK (overall_risk >= 0 AND overall_risk <= 10),
    risk_level VARCHAR(20) NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
    vulnerability_score DECIMAL(4,2),
    exposure_score DECIMAL(4,2),
    business_impact_score DECIMAL(4,2),
    threat_landscape_score DECIMAL(4,2),
    factors JSONB DEFAULT '{}',
    recommendations TEXT[],
    calculated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100)
);

-- Compliance frameworks
CREATE TABLE IF NOT EXISTS compliance_frameworks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL,
    version VARCHAR(20),
    description TEXT,
    category VARCHAR(50),
    status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'deprecated')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Compliance controls
CREATE TABLE IF NOT EXISTS compliance_controls (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    framework_id UUID NOT NULL REFERENCES compliance_frameworks(id) ON DELETE CASCADE,
    control_id VARCHAR(50) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    category VARCHAR(100),
    subcategory VARCHAR(100),
    implementation_guidance TEXT,
    testing_procedures TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Compliance mappings - Link findings to compliance controls
CREATE TABLE IF NOT EXISTS compliance_mappings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    control_id UUID NOT NULL REFERENCES compliance_controls(id) ON DELETE CASCADE,
    compliance_status VARCHAR(30) DEFAULT 'non_compliant' CHECK (compliance_status IN ('compliant', 'partially_compliant', 'non_compliant', 'not_applicable')),
    gap_description TEXT,
    remediation_plan TEXT,
    target_completion_date DATE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- EVIDENCE AND ARTIFACTS
-- ============================================================

-- Evidence vault metadata
CREATE TABLE IF NOT EXISTS evidence (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    finding_id UUID REFERENCES findings(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    evidence_type VARCHAR(50) NOT NULL CHECK (evidence_type IN ('screenshot', 'http_request', 'http_response', 'network_capture', 'log_file', 'certificate', 'code_snippet', 'json_data')),
    filename VARCHAR(255),
    file_size BIGINT,
    file_hash VARCHAR(64),
    mime_type VARCHAR(100),
    storage_path TEXT NOT NULL,
    encrypted BOOLEAN DEFAULT true,
    access_level VARCHAR(20) DEFAULT 'internal' CHECK (access_level IN ('public', 'internal', 'restricted', 'confidential')),
    description TEXT,
    tags TEXT[],
    metadata JSONB DEFAULT '{}',
    retention_date DATE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100)
);

-- ============================================================
-- TASKS AND SCHEDULING
-- ============================================================

-- Task queue for background processing
CREATE TABLE IF NOT EXISTS tasks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    task_type VARCHAR(100) NOT NULL,
    priority INTEGER DEFAULT 5 CHECK (priority >= 1 AND priority <= 10),
    status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    payload JSONB NOT NULL DEFAULT '{}',
    result JSONB DEFAULT '{}',
    error_message TEXT,
    retry_count INTEGER DEFAULT 0,
    max_retries INTEGER DEFAULT 3,
    scheduled_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    worker_id VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Scheduled scans
CREATE TABLE IF NOT EXISTS scan_schedules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_type VARCHAR(100) NOT NULL,
    schedule_type VARCHAR(20) NOT NULL CHECK (schedule_type IN ('once', 'daily', 'weekly', 'monthly', 'cron')),
    schedule_expression VARCHAR(100), -- Cron expression or simple schedule
    configuration JSONB DEFAULT '{}',
    enabled BOOLEAN DEFAULT true,
    next_run TIMESTAMP WITH TIME ZONE,
    last_run TIMESTAMP WITH TIME ZONE,
    run_count INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100)
);

-- ============================================================
-- NOTIFICATIONS AND WEBHOOKS
-- ============================================================

-- Notification configurations
CREATE TABLE IF NOT EXISTS notifications (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    event_type VARCHAR(100) NOT NULL,
    channel VARCHAR(50) NOT NULL CHECK (channel IN ('email', 'slack', 'webhook', 'sms')),
    enabled BOOLEAN DEFAULT true,
    configuration JSONB DEFAULT '{}',
    filters JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Webhook endpoints
CREATE TABLE IF NOT EXISTS webhooks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    url TEXT NOT NULL,
    secret VARCHAR(100),
    events TEXT[] NOT NULL,
    enabled BOOLEAN DEFAULT true,
    retry_policy JSONB DEFAULT '{"max_retries": 3, "backoff": "exponential"}',
    last_triggered TIMESTAMP WITH TIME ZONE,
    success_count INTEGER DEFAULT 0,
    failure_count INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100)
);

-- ============================================================
-- AUDIT AND LOGGING
-- ============================================================

-- Audit trail
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id),
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id UUID,
    old_values JSONB,
    new_values JSONB,
    ip_address INET,
    user_agent TEXT,
    session_id VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- System logs
CREATE TABLE IF NOT EXISTS system_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    level VARCHAR(20) NOT NULL CHECK (level IN ('debug', 'info', 'warn', 'error', 'fatal')),
    message TEXT NOT NULL,
    component VARCHAR(100),
    correlation_id UUID,
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- INDEXES FOR PERFORMANCE
-- ============================================================

-- Assets indexes
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);
CREATE INDEX IF NOT EXISTS idx_assets_status ON assets(status);
CREATE INDEX IF NOT EXISTS idx_assets_priority ON assets(priority);
CREATE INDEX IF NOT EXISTS idx_assets_created_at ON assets(created_at);
CREATE INDEX IF NOT EXISTS idx_assets_tags ON assets USING GIN(tags);
CREATE INDEX IF NOT EXISTS idx_assets_metadata ON assets USING GIN(metadata);

-- Findings indexes
CREATE INDEX IF NOT EXISTS idx_findings_asset_id ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_cvss_score ON findings(cvss_score);
CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_assigned_to ON findings(assigned_to);
CREATE INDEX IF NOT EXISTS idx_findings_due_date ON findings(due_date);
CREATE INDEX IF NOT EXISTS idx_findings_cwe_id ON findings(cwe_id);
CREATE INDEX IF NOT EXISTS idx_findings_scanner ON findings(scanner);

-- Scans indexes
CREATE INDEX IF NOT EXISTS idx_scans_asset_id ON scans(asset_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_scan_type ON scans(scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_scans_completed_at ON scans(completed_at);

-- Users indexes
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

-- Risk assessments indexes
CREATE INDEX IF NOT EXISTS idx_risk_assessments_asset_id ON risk_assessments(asset_id);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_risk_level ON risk_assessments(risk_level);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_calculated_at ON risk_assessments(calculated_at);

-- Compliance indexes
CREATE INDEX IF NOT EXISTS idx_compliance_controls_framework_id ON compliance_controls(framework_id);
CREATE INDEX IF NOT EXISTS idx_compliance_controls_control_id ON compliance_controls(control_id);
CREATE INDEX IF NOT EXISTS idx_compliance_mappings_finding_id ON compliance_mappings(finding_id);
CREATE INDEX IF NOT EXISTS idx_compliance_mappings_control_id ON compliance_mappings(control_id);

-- Evidence indexes
CREATE INDEX IF NOT EXISTS idx_evidence_finding_id ON evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_evidence_scan_id ON evidence(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_type ON evidence(evidence_type);
CREATE INDEX IF NOT EXISTS idx_evidence_created_at ON evidence(created_at);
CREATE INDEX IF NOT EXISTS idx_evidence_tags ON evidence USING GIN(tags);

-- Tasks indexes
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_tasks_priority ON tasks(priority);
CREATE INDEX IF NOT EXISTS idx_tasks_task_type ON tasks(task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_scheduled_at ON tasks(scheduled_at);
CREATE INDEX IF NOT EXISTS idx_tasks_worker_id ON tasks(worker_id);

-- Audit logs indexes
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource_type ON audit_logs(resource_type);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource_id ON audit_logs(resource_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);

-- System logs indexes
CREATE INDEX IF NOT EXISTS idx_system_logs_level ON system_logs(level);
CREATE INDEX IF NOT EXISTS idx_system_logs_component ON system_logs(component);
CREATE INDEX IF NOT EXISTS idx_system_logs_correlation_id ON system_logs(correlation_id);
CREATE INDEX IF NOT EXISTS idx_system_logs_created_at ON system_logs(created_at);

-- ============================================================
-- VIEWS FOR REPORTING
-- ============================================================

-- Asset summary view
CREATE OR REPLACE VIEW asset_summary AS
SELECT 
    a.id,
    a.name,
    a.type,
    a.status,
    a.priority,
    COUNT(f.id) as total_findings,
    COUNT(CASE WHEN f.severity = 'critical' THEN 1 END) as critical_findings,
    COUNT(CASE WHEN f.severity = 'high' THEN 1 END) as high_findings,
    COUNT(CASE WHEN f.severity = 'medium' THEN 1 END) as medium_findings,
    COUNT(CASE WHEN f.severity = 'low' THEN 1 END) as low_findings,
    COUNT(CASE WHEN f.status = 'new' THEN 1 END) as new_findings,
    AVG(f.cvss_score) as avg_cvss_score,
    MAX(f.created_at) as last_finding_date,
    (SELECT overall_risk FROM risk_assessments ra WHERE ra.asset_id = a.id ORDER BY calculated_at DESC LIMIT 1) as current_risk_score
FROM assets a
LEFT JOIN findings f ON a.id = f.asset_id
GROUP BY a.id, a.name, a.type, a.status, a.priority;

-- Security metrics view
CREATE OR REPLACE VIEW security_metrics AS
SELECT 
    COUNT(DISTINCT a.id) as total_assets,
    COUNT(DISTINCT CASE WHEN a.status = 'active' THEN a.id END) as active_assets,
    COUNT(f.id) as total_findings,
    COUNT(CASE WHEN f.severity = 'critical' THEN 1 END) as critical_findings,
    COUNT(CASE WHEN f.severity = 'high' THEN 1 END) as high_findings,
    COUNT(CASE WHEN f.status = 'new' THEN 1 END) as new_findings,
    COUNT(CASE WHEN f.status = 'resolved' THEN 1 END) as resolved_findings,
    AVG(CASE WHEN f.cvss_score > 0 THEN f.cvss_score END) as avg_cvss_score,
    COUNT(DISTINCT s.id) as total_scans,
    COUNT(DISTINCT CASE WHEN s.status = 'running' THEN s.id END) as running_scans
FROM assets a
LEFT JOIN findings f ON a.id = f.asset_id
LEFT JOIN scans s ON a.id = s.asset_id;

-- ============================================================
-- FUNCTIONS AND TRIGGERS
-- ============================================================

-- Update timestamp trigger function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Apply update triggers
CREATE TRIGGER update_assets_updated_at BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_findings_updated_at BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Audit trigger function
CREATE OR REPLACE FUNCTION audit_trigger()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO audit_logs (action, resource_type, resource_id, new_values)
        VALUES ('CREATE', TG_TABLE_NAME, NEW.id, row_to_json(NEW));
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        INSERT INTO audit_logs (action, resource_type, resource_id, old_values, new_values)
        VALUES ('UPDATE', TG_TABLE_NAME, NEW.id, row_to_json(OLD), row_to_json(NEW));
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO audit_logs (action, resource_type, resource_id, old_values)
        VALUES ('DELETE', TG_TABLE_NAME, OLD.id, row_to_json(OLD));
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ language 'plpgsql';

-- Apply audit triggers to key tables
CREATE TRIGGER assets_audit_trigger
    AFTER INSERT OR UPDATE OR DELETE ON assets
    FOR EACH ROW EXECUTE FUNCTION audit_trigger();

CREATE TRIGGER findings_audit_trigger
    AFTER INSERT OR UPDATE OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION audit_trigger();

CREATE TRIGGER users_audit_trigger
    AFTER INSERT OR UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION audit_trigger();

-- ============================================================
-- INITIAL DATA
-- ============================================================

-- Insert default compliance frameworks
INSERT INTO compliance_frameworks (name, version, description, category) VALUES
('OWASP Top 10', '2021', 'OWASP Top 10 Web Application Security Risks', 'web_security'),
('NIST Cybersecurity Framework', '1.1', 'Framework for Improving Critical Infrastructure Cybersecurity', 'general'),
('CIS Controls', '8.0', 'CIS Critical Security Controls', 'general'),
('ISO 27001', '2013', 'Information Security Management Systems', 'iso'),
('PCI DSS', '4.0', 'Payment Card Industry Data Security Standard', 'compliance')
ON CONFLICT (name) DO NOTHING;

-- Insert sample OWASP Top 10 controls
INSERT INTO compliance_controls (framework_id, control_id, title, description, category) 
SELECT 
    cf.id,
    'A01:2021',
    'Broken Access Control',
    'Access control enforces policy such that users cannot act outside of their intended permissions.',
    'Access Control'
FROM compliance_frameworks cf WHERE cf.name = 'OWASP Top 10'
UNION ALL
SELECT 
    cf.id,
    'A02:2021',
    'Cryptographic Failures',
    'Failures related to cryptography which often leads to sensitive data exposure.',
    'Cryptography'
FROM compliance_frameworks cf WHERE cf.name = 'OWASP Top 10'
UNION ALL
SELECT 
    cf.id,
    'A03:2021',
    'Injection',
    'An application is vulnerable to attack when user-supplied data is not validated, filtered, or sanitized.',
    'Input Validation'
FROM compliance_frameworks cf WHERE cf.name = 'OWASP Top 10'
ON CONFLICT DO NOTHING;

-- Create default admin user (password: admin123 - change in production!)
INSERT INTO users (username, email, password_hash, first_name, last_name, role)
VALUES (
    'admin',
    'admin@sentinel.local',
    crypt('admin123', gen_salt('bf')),
    'System',
    'Administrator',
    'admin'
) ON CONFLICT (username) DO NOTHING;

COMMIT;
