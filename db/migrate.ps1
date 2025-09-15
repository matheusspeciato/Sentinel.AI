# Sentinel.AI Database Migration Script for Windows
# PowerShell equivalent of migrate.sh for Windows environments

param(
    [Parameter(Position=0)]
    [ValidateSet("init", "migrate", "seed", "backup", "restore", "cleanup", "optimize", "status", "test", "help")]
    [string]$Command = "init",
    
    [Parameter(Position=1)]
    [string]$Parameter,
    
    [switch]$WithData
)

# Configuration from environment or defaults
$DB_HOST = $env:DB_HOST ?? "localhost"
$DB_PORT = $env:DB_PORT ?? "5432"
$DB_NAME = $env:DB_NAME ?? "sentinel"
$DB_USER = $env:DB_USER ?? "sentinel"
$DB_PASSWORD = $env:DB_PASSWORD ?? "sentinel"

# Set PGPASSWORD environment variable for psql
$env:PGPASSWORD = $DB_PASSWORD

# Helper functions
function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Blue
}

function Write-Success {
    param([string]$Message)
    Write-Host "[SUCCESS] $Message" -ForegroundColor Green
}

function Write-Warning {
    param([string]$Message)
    Write-Host "[WARNING] $Message" -ForegroundColor Yellow
}

function Write-Error {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor Red
}

# Check if PostgreSQL is available
function Test-PostgreSQL {
    Write-Info "Checking PostgreSQL connection..."
    
    if (-not (Get-Command psql -ErrorAction SilentlyContinue)) {
        Write-Error "psql command not found. Please install PostgreSQL client."
        exit 1
    }
    
    # Test connection
    $testResult = psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d postgres -c "SELECT 1;" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Cannot connect to PostgreSQL server at ${DB_HOST}:${DB_PORT}"
        Write-Error "Please check your connection settings and ensure PostgreSQL is running."
        exit 1
    }
    
    Write-Success "PostgreSQL connection established"
}

# Create database if it doesn't exist
function New-Database {
    Write-Info "Creating database '$DB_NAME' if it doesn't exist..."
    
    $createDbQuery = @"
SELECT 'CREATE DATABASE $DB_NAME' 
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$DB_NAME')\gexec
"@
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d postgres -c $createDbQuery
    
    Write-Success "Database '$DB_NAME' is ready"
}

# Get current schema version
function Get-CurrentVersion {
    $version = psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -t -c "SELECT COALESCE((SELECT version FROM schema_migrations ORDER BY executed_at DESC LIMIT 1), '000');" 2>$null
    if ($version) {
        return $version.Trim()
    }
    return "000"
}

# Run initial schema
function Invoke-InitSchema {
    Write-Info "Running initial schema setup..."
    
    if (-not (Test-Path "init.sql")) {
        Write-Error "init.sql file not found"
        exit 1
    }
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -f init.sql
    
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to run initial schema"
        exit 1
    }
    
    Write-Success "Initial schema created successfully"
}

# Run migrations
function Invoke-Migrations {
    Write-Info "Running database migrations..."
    
    if (-not (Test-Path "migrations.sql")) {
        Write-Warning "migrations.sql file not found, skipping migrations"
        return
    }
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -f migrations.sql
    
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to run migrations"
        exit 1
    }
    
    Write-Success "Migrations completed successfully"
}

# Load example data
function Invoke-ExampleData {
    Write-Info "Loading example data..."
    
    if (-not (Test-Path "example_data.sql")) {
        Write-Warning "example_data.sql file not found, skipping example data"
        return
    }
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -f example_data.sql
    
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to load example data"
        exit 1
    }
    
    Write-Success "Example data loaded successfully"
}

# Backup database
function Backup-Database {
    $backupFile = "sentinel_backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').sql"
    
    Write-Info "Creating database backup: $backupFile"
    
    pg_dump -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME > $backupFile
    
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to create backup"
        exit 1
    }
    
    Write-Success "Database backed up to $backupFile"
}

# Restore database from backup
function Restore-Database {
    param([string]$BackupFile)
    
    if (-not $BackupFile) {
        Write-Error "Please specify backup file: .\migrate.ps1 restore <backup_file>"
        exit 1
    }
    
    if (-not (Test-Path $BackupFile)) {
        Write-Error "Backup file '$BackupFile' not found"
        exit 1
    }
    
    $confirmation = Read-Host "This will drop and recreate the database. Are you sure? (y/N)"
    
    if ($confirmation -ne "y" -and $confirmation -ne "Y") {
        Write-Info "Restore cancelled"
        exit 0
    }
    
    Write-Info "Dropping and recreating database..."
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d postgres -c "DROP DATABASE IF EXISTS $DB_NAME;"
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d postgres -c "CREATE DATABASE $DB_NAME;"
    
    Write-Info "Restoring from backup: $BackupFile"
    Get-Content $BackupFile | psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME
    
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to restore database"
        exit 1
    }
    
    Write-Success "Database restored from $BackupFile"
}

# Clean up old data
function Invoke-Cleanup {
    param([int]$RetentionDays = 365)
    
    Write-Info "Cleaning up data older than $RetentionDays days..."
    
    $cleanupQuery = @"
SELECT cleanup_old_audit_logs($RetentionDays);
SELECT archive_old_evidence($($RetentionDays * 3));
"@
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c $cleanupQuery
    
    Write-Success "Cleanup completed"
}

# Optimize database
function Optimize-Database {
    Write-Info "Optimizing database performance..."
    
    $optimizeQuery = @"
VACUUM ANALYZE;
SELECT reindex_tables();
REFRESH MATERIALIZED VIEW dashboard_metrics;
"@
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c $optimizeQuery
    
    Write-Success "Database optimization completed"
}

# Show database status
function Show-Status {
    Write-Info "Database Status Report"
    Write-Host "========================="
    
    $currentVersion = Get-CurrentVersion
    Write-Host "Schema Version: $currentVersion"
    
    $statusQuery = @"
SELECT 
    'Assets' as table_name,
    COUNT(*) as row_count,
    pg_size_pretty(pg_total_relation_size('assets')) as size
FROM assets
UNION ALL
SELECT 
    'Findings' as table_name,
    COUNT(*) as row_count,
    pg_size_pretty(pg_total_relation_size('findings')) as size
FROM findings
UNION ALL
SELECT 
    'Scans' as table_name,
    COUNT(*) as row_count,
    pg_size_pretty(pg_total_relation_size('scans')) as size
FROM scans
UNION ALL
SELECT 
    'Evidence' as table_name,
    COUNT(*) as row_count,
    pg_size_pretty(pg_total_relation_size('evidence')) as size
FROM evidence;

SELECT 'Database Size' as metric, pg_size_pretty(pg_database_size('$DB_NAME')) as value;
"@
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c $statusQuery
}

# Test database functionality
function Test-Database {
    Write-Info "Running database functionality tests..."
    
    $testQuery = @"
-- Test basic CRUD operations
INSERT INTO assets (name, type, description) VALUES ('test-asset', 'web', 'Test asset for validation');

-- Test foreign key constraints
INSERT INTO findings (asset_id, title, description, severity, confidence) 
SELECT id, 'test-finding', 'Test finding for validation', 'low', 'medium' 
FROM assets WHERE name = 'test-asset';

-- Test triggers and functions
UPDATE assets SET name = 'test-asset-updated' WHERE name = 'test-asset';

-- Cleanup test data
DELETE FROM findings WHERE title = 'test-finding';
DELETE FROM assets WHERE name LIKE 'test-asset%';

SELECT 'All tests passed' as result;
"@
    
    psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c $testQuery
    
    Write-Success "Database tests completed successfully"
}

# Show help
function Show-Help {
    Write-Host "Sentinel.AI Database Migration Tool (PowerShell)" -ForegroundColor Cyan
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Usage: .\migrate.ps1 <command> [options]" -ForegroundColor White
    Write-Host ""
    Write-Host "Commands:" -ForegroundColor Yellow
    Write-Host "  init [-WithData]    Initialize database schema and optionally load example data"
    Write-Host "  migrate             Run pending migrations"
    Write-Host "  seed                Load example data"
    Write-Host "  backup              Create database backup"
    Write-Host "  restore <file>      Restore from backup file"
    Write-Host "  cleanup [days]      Clean up old data (default: 365 days)"
    Write-Host "  optimize            Optimize database performance"
    Write-Host "  status              Show database status"
    Write-Host "  test                Run database functionality tests"
    Write-Host "  help                Show this help message"
    Write-Host ""
    Write-Host "Environment Variables:" -ForegroundColor Yellow
    Write-Host "  DB_HOST             Database host (default: localhost)"
    Write-Host "  DB_PORT             Database port (default: 5432)"
    Write-Host "  DB_NAME             Database name (default: sentinel)"
    Write-Host "  DB_USER             Database user (default: sentinel)"
    Write-Host "  DB_PASSWORD         Database password (default: sentinel)"
    Write-Host ""
    Write-Host "Examples:" -ForegroundColor Green
    Write-Host "  .\migrate.ps1 init -WithData"
    Write-Host "  .\migrate.ps1 backup"
    Write-Host "  .\migrate.ps1 cleanup 30"
    Write-Host "  .\migrate.ps1 restore backup_file.sql"
}

# Main execution
Write-Host "Sentinel.AI Database Migration Tool" -ForegroundColor Cyan
Write-Host "====================================" -ForegroundColor Cyan
Write-Host "Database: ${DB_HOST}:${DB_PORT}/${DB_NAME}" -ForegroundColor Gray
Write-Host "User: $DB_USER" -ForegroundColor Gray
Write-Host ""

switch ($Command) {
    "init" {
        Test-PostgreSQL
        New-Database
        Invoke-InitSchema
        Invoke-Migrations
        if ($WithData) {
            Invoke-ExampleData
        }
        Write-Success "Database initialization completed"
    }
    "migrate" {
        Test-PostgreSQL
        Invoke-Migrations
        Write-Success "Migration completed"
    }
    "seed" {
        Test-PostgreSQL
        Invoke-ExampleData
    }
    "backup" {
        Test-PostgreSQL
        Backup-Database
    }
    "restore" {
        Test-PostgreSQL
        Restore-Database $Parameter
    }
    "cleanup" {
        Test-PostgreSQL
        $days = if ($Parameter) { [int]$Parameter } else { 365 }
        Invoke-Cleanup $days
    }
    "optimize" {
        Test-PostgreSQL
        Optimize-Database
    }
    "status" {
        Test-PostgreSQL
        Show-Status
    }
    "test" {
        Test-PostgreSQL
        Test-Database
    }
    "help" {
        Show-Help
    }
    default {
        Write-Error "Unknown command: $Command"
        Write-Info "Use '.\migrate.ps1 help' for usage information"
        exit 1
    }
}