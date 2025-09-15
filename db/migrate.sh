#!/bin/bash

# Sentinel.AI Database Migration Script
# Handles database initialization, migrations, and maintenance

set -e

# Configuration
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-sentinel}"
DB_USER="${DB_USER:-sentinel}"
DB_PASSWORD="${DB_PASSWORD:-sentinel}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if PostgreSQL is available
check_postgres() {
    log_info "Checking PostgreSQL connection..."
    
    if ! command -v psql &> /dev/null; then
        log_error "psql command not found. Please install PostgreSQL client."
        exit 1
    fi
    
    # Test connection
    if ! PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -c "SELECT 1;" &> /dev/null; then
        log_error "Cannot connect to PostgreSQL server at $DB_HOST:$DB_PORT"
        log_error "Please check your connection settings and ensure PostgreSQL is running."
        exit 1
    fi
    
    log_success "PostgreSQL connection established"
}

# Create database if it doesn't exist
create_database() {
    log_info "Creating database '$DB_NAME' if it doesn't exist..."
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -c "
        SELECT 'CREATE DATABASE $DB_NAME' 
        WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$DB_NAME')\gexec"
    
    log_success "Database '$DB_NAME' is ready"
}

# Check current schema version
get_current_version() {
    local version
    version=$(PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -t -c "
        SELECT COALESCE((SELECT version FROM schema_migrations ORDER BY executed_at DESC LIMIT 1), '000');
    " 2>/dev/null | tr -d ' ')
    
    echo "$version"
}

# Run initial schema
run_init_schema() {
    log_info "Running initial schema setup..."
    
    if [ ! -f "init.sql" ]; then
        log_error "init.sql file not found"
        exit 1
    fi
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -f init.sql
    
    log_success "Initial schema created successfully"
}

# Run migrations
run_migrations() {
    log_info "Running database migrations..."
    
    if [ ! -f "migrations.sql" ]; then
        log_warning "migrations.sql file not found, skipping migrations"
        return 0
    fi
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -f migrations.sql
    
    log_success "Migrations completed successfully"
}

# Load example data
load_example_data() {
    log_info "Loading example data..."
    
    if [ ! -f "example_data.sql" ]; then
        log_warning "example_data.sql file not found, skipping example data"
        return 0
    fi
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -f example_data.sql
    
    log_success "Example data loaded successfully"
}

# Backup database
backup_database() {
    local backup_file="sentinel_backup_$(date +%Y%m%d_%H%M%S).sql"
    
    log_info "Creating database backup: $backup_file"
    
    PGPASSWORD="$DB_PASSWORD" pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" > "$backup_file"
    
    log_success "Database backed up to $backup_file"
}

# Restore database from backup
restore_database() {
    local backup_file="$1"
    
    if [ -z "$backup_file" ]; then
        log_error "Please specify backup file: $0 restore <backup_file>"
        exit 1
    fi
    
    if [ ! -f "$backup_file" ]; then
        log_error "Backup file '$backup_file' not found"
        exit 1
    fi
    
    log_warning "This will drop and recreate the database. Are you sure? (y/N)"
    read -r confirmation
    
    if [ "$confirmation" != "y" ] && [ "$confirmation" != "Y" ]; then
        log_info "Restore cancelled"
        exit 0
    fi
    
    log_info "Dropping and recreating database..."
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -c "DROP DATABASE IF EXISTS $DB_NAME;"
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -c "CREATE DATABASE $DB_NAME;"
    
    log_info "Restoring from backup: $backup_file"
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" < "$backup_file"
    
    log_success "Database restored from $backup_file"
}

# Clean up old data
cleanup_old_data() {
    local retention_days="${1:-365}"
    
    log_info "Cleaning up data older than $retention_days days..."
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c "
        SELECT cleanup_old_audit_logs($retention_days);
        SELECT archive_old_evidence($retention_days * 3); -- Keep evidence longer
    "
    
    log_success "Cleanup completed"
}

# Optimize database
optimize_database() {
    log_info "Optimizing database performance..."
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c "
        VACUUM ANALYZE;
        SELECT reindex_tables();
        REFRESH MATERIALIZED VIEW dashboard_metrics;
    "
    
    log_success "Database optimization completed"
}

# Show database status
show_status() {
    log_info "Database Status Report"
    echo "========================="
    
    local current_version
    current_version=$(get_current_version)
    echo "Schema Version: $current_version"
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c "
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
    "
}

# Test database functionality
test_database() {
    log_info "Running database functionality tests..."
    
    PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c "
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
    "
    
    log_success "Database tests completed successfully"
}

# Main execution
main() {
    local command="${1:-init}"
    
    echo "Sentinel.AI Database Migration Tool"
    echo "===================================="
    echo "Database: $DB_HOST:$DB_PORT/$DB_NAME"
    echo "User: $DB_USER"
    echo ""
    
    case "$command" in
        "init")
            check_postgres
            create_database
            run_init_schema
            run_migrations
            if [ "${2:-}" = "--with-data" ]; then
                load_example_data
            fi
            log_success "Database initialization completed"
            ;;
        "migrate")
            check_postgres
            run_migrations
            log_success "Migration completed"
            ;;
        "seed")
            check_postgres
            load_example_data
            ;;
        "backup")
            check_postgres
            backup_database
            ;;
        "restore")
            check_postgres
            restore_database "$2"
            ;;
        "cleanup")
            check_postgres
            cleanup_old_data "$2"
            ;;
        "optimize")
            check_postgres
            optimize_database
            ;;
        "status")
            check_postgres
            show_status
            ;;
        "test")
            check_postgres
            test_database
            ;;
        "help"|"-h"|"--help")
            echo "Usage: $0 <command> [options]"
            echo ""
            echo "Commands:"
            echo "  init [--with-data]  Initialize database schema and optionally load example data"
            echo "  migrate             Run pending migrations"
            echo "  seed                Load example data"
            echo "  backup              Create database backup"
            echo "  restore <file>      Restore from backup file"
            echo "  cleanup [days]      Clean up old data (default: 365 days)"
            echo "  optimize            Optimize database performance"
            echo "  status              Show database status"
            echo "  test                Run database functionality tests"
            echo "  help                Show this help message"
            echo ""
            echo "Environment Variables:"
            echo "  DB_HOST             Database host (default: localhost)"
            echo "  DB_PORT             Database port (default: 5432)"
            echo "  DB_NAME             Database name (default: sentinel)"
            echo "  DB_USER             Database user (default: sentinel)"
            echo "  DB_PASSWORD         Database password (default: sentinel)"
            ;;
        *)
            log_error "Unknown command: $command"
            log_info "Use '$0 help' for usage information"
            exit 1
            ;;
    esac
}

# Run main function with all arguments
main "$@"
