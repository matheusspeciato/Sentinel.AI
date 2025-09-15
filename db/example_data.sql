-- Sentinel.AI Example Data
-- Comprehensive sample data for development and testing

-- Sample assets
INSERT INTO assets (id, name, type, url, description, priority, tags, metadata) VALUES
(uuid_generate_v4(), 'Production Web App', 'web', 'https://app.example.com', 'Main customer-facing web application', 'critical', ARRAY['production', 'web', 'customer-facing'], '{"framework": "React", "technology": ["Node.js", "PostgreSQL"], "environment": "production"}'),
(uuid_generate_v4(), 'Internal API Gateway', 'api', 'https://api-internal.example.com', 'Internal microservices API gateway', 'high', ARRAY['internal', 'api', 'microservices'], '{"framework": "Express.js", "technology": ["Node.js", "Redis"], "environment": "production"}'),
(uuid_generate_v4(), 'Corporate Network', 'network', '192.168.1.0/24', 'Main corporate network infrastructure', 'high', ARRAY['network', 'infrastructure', 'internal'], '{"subnet": "192.168.1.0/24", "vlan": "100", "location": "datacenter-1"}'),
(uuid_generate_v4(), 'Mobile Banking App', 'mobile', 'https://play.google.com/store/apps/details?id=com.example.banking', 'Customer mobile banking application', 'critical', ARRAY['mobile', 'banking', 'customer'], '{"platform": "Android", "version": "2.1.0", "min_sdk": "21"}'),
(uuid_generate_v4(), 'AWS Infrastructure', 'cloud', 'arn:aws:ec2:us-east-1:123456789012', 'AWS cloud infrastructure and services', 'high', ARRAY['cloud', 'aws', 'infrastructure'], '{"provider": "AWS", "region": "us-east-1", "account_id": "123456789012"}'),
(uuid_generate_v4(), 'Development Environment', 'web', 'https://dev.example.com', 'Development and testing environment', 'medium', ARRAY['development', 'testing', 'non-production'], '{"framework": "React", "technology": ["Node.js", "PostgreSQL"], "environment": "development"}'),
(uuid_generate_v4(), 'Legacy Admin Panel', 'web', 'https://admin-legacy.example.com', 'Legacy administration interface', 'medium', ARRAY['legacy', 'admin', 'internal'], '{"framework": "PHP", "technology": ["PHP", "MySQL"], "status": "legacy"}');

-- Sample findings
INSERT INTO findings (id, asset_id, title, description, severity, confidence, cvss_score, cvss_vector, cwe_id, owasp_category, scanner, location, evidence, remediation, references) VALUES
(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Production Web App'), 'Missing Security Headers', 'The application is missing critical security headers including X-Frame-Options, X-Content-Type-Options, and Content-Security-Policy', 'medium', 'high', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N', 'CWE-693', 'A05:2021-Security Misconfiguration', 'web_headers_scanner', '{"url": "https://app.example.com", "headers": ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"]}', '[{"type": "http_response", "description": "HTTP response headers"}]', 'Implement proper security headers in web server configuration', ARRAY['https://owasp.org/www-project-secure-headers/', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Production Web App'), 'Reflected Cross-Site Scripting (XSS)', 'User input is reflected in the response without proper encoding, allowing for XSS attacks', 'high', 'high', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'CWE-79', 'A03:2021-Injection', 'xss_scanner', '{"url": "https://app.example.com/search", "parameter": "q", "method": "GET"}', '[{"type": "http_request", "description": "XSS payload request"}, {"type": "screenshot", "description": "XSS execution proof"}]', 'Implement proper input validation and output encoding', ARRAY['https://owasp.org/www-community/attacks/xss/', 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Internal API Gateway'), 'Weak SSL/TLS Configuration', 'The SSL/TLS configuration supports weak cipher suites and protocols', 'medium', 'high', 4.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N', 'CWE-326', 'A02:2021-Cryptographic Failures', 'ssl_scanner', '{"url": "https://api-internal.example.com", "port": 443}', '[{"type": "certificate", "description": "SSL certificate and configuration"}, {"type": "network_capture", "description": "TLS handshake capture"}]', 'Update SSL/TLS configuration to use strong cipher suites and disable weak protocols', ARRAY['https://wiki.mozilla.org/Security/Server_Side_TLS', 'https://ssl-config.mozilla.org/']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Corporate Network'), 'Open Administrative Ports', 'Administrative services are exposed on the network without proper access controls', 'high', 'high', 8.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'CWE-284', 'A01:2021-Broken Access Control', 'network_scanner', '{"ip": "192.168.1.100", "ports": [22, 3389, 5900], "services": ["SSH", "RDP", "VNC"]}', '[{"type": "network_capture", "description": "Port scan results"}, {"type": "log_file", "description": "Network access logs"}]', 'Implement network segmentation and restrict administrative access', ARRAY['https://www.nist.gov/cyberframework/online-learning/components-framework']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Mobile Banking App'), 'Insufficient Certificate Pinning', 'The mobile application does not implement proper certificate pinning', 'medium', 'medium', 5.9, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', 'CWE-295', 'A02:2021-Cryptographic Failures', 'mobile_scanner', '{"app_id": "com.example.banking", "version": "2.1.0", "platform": "Android"}', '[{"type": "code_snippet", "description": "Network security configuration"}, {"type": "json_data", "description": "Certificate validation results"}]', 'Implement certificate pinning in the mobile application', ARRAY['https://owasp.org/www-community/controls/Certificate_and_Public_Key_Pinning']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'AWS Infrastructure'), 'Unrestricted Security Group Rules', 'Security groups contain overly permissive rules allowing unnecessary network access', 'high', 'high', 7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'CWE-284', 'A01:2021-Broken Access Control', 'cloud_scanner', '{"security_group_id": "sg-12345678", "region": "us-east-1", "rules": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}]}', '[{"type": "json_data", "description": "Security group configuration"}, {"type": "log_file", "description": "CloudTrail access logs"}]', 'Review and restrict security group rules following least privilege principle', ARRAY['https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Legacy Admin Panel'), 'Use of Deprecated Cryptographic Algorithm', 'The application uses MD5 for password hashing which is cryptographically broken', 'critical', 'high', 9.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 'CWE-327', 'A02:2021-Cryptographic Failures', 'code_scanner', '{"file": "auth.php", "line": 42, "function": "md5()"}', '[{"type": "code_snippet", "description": "Vulnerable password hashing code"}, {"type": "json_data", "description": "Cryptographic analysis results"}]', 'Replace MD5 with a secure password hashing algorithm like bcrypt or Argon2', ARRAY['https://owasp.org/www-project-cheat-sheets/cheatsheets/Password_Storage_Cheat_Sheet.html']),

(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Development Environment'), 'Default Credentials in Use', 'Default administrative credentials are still active on the development system', 'medium', 'high', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'CWE-798', 'A07:2021-Identification and Authentication Failures', 'credential_scanner', '{"service": "admin_panel", "username": "admin", "password": "admin"}', '[{"type": "screenshot", "description": "Login with default credentials"}, {"type": "log_file", "description": "Authentication logs"}]', 'Change all default credentials and implement strong password policies', ARRAY['https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication']);

-- Sample scans
INSERT INTO scans (id, asset_id, scan_type, status, configuration, results, started_at, completed_at) VALUES
(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Production Web App'), 'web_vulnerability_scan', 'completed', '{"depth": "deep", "follow_redirects": true, "max_pages": 1000}', '{"findings_count": 3, "pages_scanned": 247, "duration_seconds": 1847}', CURRENT_TIMESTAMP - INTERVAL '2 hours', CURRENT_TIMESTAMP - INTERVAL '1 hour 30 minutes'),
(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Corporate Network'), 'network_discovery_scan', 'completed', '{"port_range": "1-65535", "ping_scan": true, "service_detection": true}', '{"hosts_discovered": 45, "services_identified": 128, "duration_seconds": 3600}', CURRENT_TIMESTAMP - INTERVAL '6 hours', CURRENT_TIMESTAMP - INTERVAL '5 hours'),
(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'Internal API Gateway'), 'ssl_tls_scan', 'running', '{"check_certificates": true, "cipher_analysis": true}', '{}', CURRENT_TIMESTAMP - INTERVAL '15 minutes', NULL),
(uuid_generate_v4(), (SELECT id FROM assets WHERE name = 'AWS Infrastructure'), 'cloud_security_scan', 'queued', '{"services": ["ec2", "s3", "iam", "vpc"], "compliance_frameworks": ["cis", "nist"]}', '{}', NULL, NULL);

-- Sample risk assessments
INSERT INTO risk_assessments (asset_id, overall_risk, risk_level, vulnerability_score, exposure_score, business_impact_score, threat_landscape_score, factors, recommendations) VALUES
((SELECT id FROM assets WHERE name = 'Production Web App'), 7.2, 'high', 6.8, 8.5, 9.0, 6.5, '{"vulnerability_count": 3, "critical_findings": 0, "high_findings": 1, "internet_facing": true, "customer_data": true}', ARRAY['Address XSS vulnerability immediately', 'Implement comprehensive security headers', 'Conduct regular penetration testing']),
((SELECT id FROM assets WHERE name = 'Corporate Network'), 8.1, 'high', 8.5, 7.2, 8.0, 8.8, '{"vulnerability_count": 1, "critical_findings": 0, "high_findings": 1, "internal_network": true, "admin_access": true}', ARRAY['Implement network segmentation', 'Restrict administrative access', 'Deploy network monitoring']),
((SELECT id FROM assets WHERE name = 'Legacy Admin Panel'), 9.1, 'critical', 9.5, 7.8, 8.5, 9.2, '{"vulnerability_count": 1, "critical_findings": 1, "high_findings": 0, "contains_sensitive_data": true, "legacy_system": true}', ARRAY['Replace deprecated cryptographic functions immediately', 'Plan legacy system modernization', 'Implement additional access controls']);

-- Sample compliance mappings
INSERT INTO compliance_mappings (finding_id, control_id, compliance_status, gap_description, remediation_plan) VALUES
((SELECT id FROM findings WHERE title = 'Reflected Cross-Site Scripting (XSS)'), (SELECT id FROM compliance_controls WHERE control_id = 'A03:2021'), 'non_compliant', 'Input validation and output encoding not properly implemented', 'Implement comprehensive input validation and context-aware output encoding'),
((SELECT id FROM findings WHERE title = 'Use of Deprecated Cryptographic Algorithm'), (SELECT id FROM compliance_controls WHERE control_id = 'A02:2021'), 'non_compliant', 'Using cryptographically broken MD5 algorithm for password hashing', 'Migrate to secure password hashing algorithm (bcrypt/Argon2)');

-- Sample evidence records
INSERT INTO evidence (finding_id, evidence_type, filename, file_size, storage_path, description, tags) VALUES
((SELECT id FROM findings WHERE title = 'Reflected Cross-Site Scripting (XSS)'), 'screenshot', 'xss_proof.png', 245760, '/evidence/screenshots/xss_proof.png', 'Screenshot demonstrating XSS execution', ARRAY['xss', 'proof-of-concept', 'web']),
((SELECT id FROM findings WHERE title = 'Missing Security Headers'), 'http_response', 'missing_headers_response.txt', 2048, '/evidence/http/missing_headers_response.txt', 'HTTP response showing missing security headers', ARRAY['headers', 'http', 'security']),
((SELECT id FROM findings WHERE title = 'Weak SSL/TLS Configuration'), 'certificate', 'ssl_certificate.pem', 4096, '/evidence/certificates/ssl_certificate.pem', 'SSL certificate with weak configuration', ARRAY['ssl', 'certificate', 'crypto']);

-- Sample scheduled scans
INSERT INTO scan_schedules (asset_id, scan_type, schedule_type, schedule_expression, configuration, next_run) VALUES
((SELECT id FROM assets WHERE name = 'Production Web App'), 'web_vulnerability_scan', 'weekly', '0 2 * * 1', '{"depth": "standard", "follow_redirects": true}', CURRENT_TIMESTAMP + INTERVAL '3 days'),
((SELECT id FROM assets WHERE name = 'Corporate Network'), 'network_discovery_scan', 'monthly', '0 3 1 * *', '{"port_range": "1-1000", "service_detection": true}', CURRENT_TIMESTAMP + INTERVAL '2 weeks'),
((SELECT id FROM assets WHERE name = 'AWS Infrastructure'), 'cloud_security_scan', 'daily', '0 4 * * *', '{"services": ["ec2", "s3", "iam"], "compliance_frameworks": ["cis"]}', CURRENT_TIMESTAMP + INTERVAL '1 day');

-- Sample tasks
INSERT INTO tasks (task_type, priority, status, payload, scheduled_at) VALUES
('scan_execution', 8, 'pending', '{"scan_id": "' || (SELECT id FROM scans WHERE status = 'queued') || '", "asset_id": "' || (SELECT asset_id FROM scans WHERE status = 'queued') || '"}', CURRENT_TIMESTAMP + INTERVAL '5 minutes'),
('risk_calculation', 5, 'pending', '{"asset_id": "' || (SELECT id FROM assets WHERE name = 'Development Environment') || '"}', CURRENT_TIMESTAMP + INTERVAL '10 minutes'),
('compliance_mapping', 3, 'completed', '{"finding_id": "' || (SELECT id FROM findings WHERE title = 'Missing Security Headers') || '"}', CURRENT_TIMESTAMP - INTERVAL '1 hour');

-- Sample webhooks
INSERT INTO webhooks (name, url, events, enabled) VALUES
('Slack Notifications', 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX', ARRAY['scan.completed', 'finding.created', 'finding.critical'], true),
('Security Team Alerts', 'https://security-alerts.example.com/webhook', ARRAY['finding.critical', 'scan.failed'], true),
('SIEM Integration', 'https://siem.example.com/api/webhook', ARRAY['finding.created', 'finding.updated', 'scan.completed'], true);

-- Sample audit logs
INSERT INTO audit_logs (user_id, action, resource_type, resource_id, new_values, ip_address, user_agent) VALUES
((SELECT id FROM users WHERE username = 'admin'), 'CREATE', 'assets', (SELECT id FROM assets WHERE name = 'Production Web App'), '{"name": "Production Web App", "type": "web"}', '192.168.1.100', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'),
((SELECT id FROM users WHERE username = 'admin'), 'UPDATE', 'findings', (SELECT id FROM findings WHERE title = 'Missing Security Headers'), '{"status": "investigating"}', '192.168.1.100', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36');

-- Update finding assignments and due dates
UPDATE findings SET 
    assigned_to = 'security.analyst@example.com',
    due_date = CURRENT_DATE + INTERVAL '30 days'
WHERE severity IN ('critical', 'high');

UPDATE findings SET 
    assigned_to = 'developer@example.com',
    due_date = CURRENT_DATE + INTERVAL '90 days'
WHERE severity = 'medium';

COMMIT;
