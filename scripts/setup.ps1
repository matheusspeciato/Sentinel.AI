#!/usr/bin/env powershell
<#
.SYNOPSIS
    Setup script for Sentinel.AI development environment
    
.DESCRIPTION
    Configures development environment with all dependencies,
    creates initial configuration, and validates setup.
    
.PARAMETER Mode
    Setup mode: full, minimal, dev
    
.EXAMPLE
    .\setup.ps1 -Mode dev
#>

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("full", "minimal", "dev")]
    [string]$Mode = "dev"
)

$ErrorActionPreference = "Stop"

function Write-Status {
    param($Message, $Type = "INFO")
    $colors = @{
        "INFO" = "White"
        "SUCCESS" = "Green" 
        "WARNING" = "Yellow"
        "ERROR" = "Red"
    }
    Write-Host "[$Type] $Message" -ForegroundColor $colors[$Type]
}

function Test-CommandExists {
    param($Command)
    try {
        Get-Command $Command -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Install-Prerequisites {
    Write-Status "Checking prerequisites..." "INFO"
    
    # Check Docker
    if (-not (Test-CommandExists "docker")) {
        Write-Status "Docker not found. Please install Docker Desktop." "ERROR"
        Write-Status "Download from: https://www.docker.com/products/docker-desktop" "INFO"
        exit 1
    } else {
        $dockerVersion = docker --version
        Write-Status "Docker found: $dockerVersion" "SUCCESS"
    }
    
    # Check Docker Compose
    if (-not (Test-CommandExists "docker-compose")) {
        Write-Status "Docker Compose not found." "ERROR"
        exit 1
    } else {
        $composeVersion = docker-compose --version
        Write-Status "Docker Compose found: $composeVersion" "SUCCESS"
    }
    
    # Check Node.js (for development)
    if ($Mode -eq "dev") {
        if (-not (Test-CommandExists "node")) {
            Write-Status "Node.js not found. Installing via winget..." "WARNING"
            try {
                winget install OpenJS.NodeJS
                Write-Status "Node.js installed successfully" "SUCCESS"
            } catch {
                Write-Status "Failed to install Node.js. Please install manually." "ERROR"
                Write-Status "Download from: https://nodejs.org/" "INFO"
            }
        } else {
            $nodeVersion = node --version
            Write-Status "Node.js found: $nodeVersion" "SUCCESS"
        }
        
        # Check Python (for workers development)
        if (-not (Test-CommandExists "python")) {
            Write-Status "Python not found. Installing via winget..." "WARNING"
            try {
                winget install Python.Python.3
                Write-Status "Python installed successfully" "SUCCESS"
            } catch {
                Write-Status "Failed to install Python. Please install manually." "ERROR"
                Write-Status "Download from: https://python.org/" "INFO"
            }
        } else {
            $pythonVersion = python --version
            Write-Status "Python found: $pythonVersion" "SUCCESS"
        }
    }
}

function Setup-Environment {
    Write-Status "Setting up environment configuration..." "INFO"
    
    # Create config directories
    $configDirs = @("config", "config\environments", "logs", "backups", "data")
    foreach ($dir in $configDirs) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-Status "Created directory: $dir" "INFO"
        }
    }
    
    # Create environment files
    $environments = @("dev", "staging", "prod")
    foreach ($env in $environments) {
        $envFile = "config\environments\$env.env"
        if (-not (Test-Path $envFile)) {
            $envContent = @"
# Sentinel.AI Configuration - $env Environment
NODE_ENV=$env

# Database Configuration
POSTGRES_HOST=db
POSTGRES_PORT=5432
POSTGRES_DB=sentinel
POSTGRES_USER=sentinel
POSTGRES_PASSWORD=sentinel

# RabbitMQ Configuration  
RABBITMQ_HOST=rabbitmq
RABBITMQ_PORT=5672
RABBITMQ_USER=sentinel
RABBITMQ_PASSWORD=sentinel
RABBITMQ_VHOST=/

# API Configuration
API_PORT=3000
API_HOST=0.0.0.0
JWT_SECRET=your-jwt-secret-here-change-in-production

# Worker Configuration
WORKER_CONCURRENCY=4
WORKER_TIMEOUT=300

# Webapp Configuration
WEBAPP_PORT=8080
WEBAPP_API_URL=http://localhost:3000

# Security Configuration
CORS_ORIGINS=http://localhost:8080,http://localhost:3001
RATE_LIMIT_WINDOW=900000
RATE_LIMIT_MAX=100

# Monitoring
LOG_LEVEL=info
METRICS_ENABLED=true
"@
            Set-Content -Path $envFile -Value $envContent
            Write-Status "Created environment file: $envFile" "SUCCESS"
        }
    }
}

function Setup-DevelopmentTools {
    if ($Mode -ne "dev") { return }
    
    Write-Status "Setting up development tools..." "INFO"
    
    # Setup Node.js dependencies for orchestrator
    if (Test-Path "orchestrator\package.json") {
        Write-Status "Installing orchestrator dependencies..." "INFO"
        Set-Location "orchestrator"
        npm install
        Set-Location ".."
        Write-Status "Orchestrator dependencies installed" "SUCCESS"
    }
    
    # Setup Python dependencies for workers
    if (Test-Path "workers\requirements.txt") {
        Write-Status "Installing worker dependencies..." "INFO"
        Set-Location "workers"
        python -m pip install --upgrade pip
        pip install -r requirements.txt
        Set-Location ".."
        Write-Status "Worker dependencies installed" "SUCCESS"
    }
    
    # Setup webapp dependencies
    if (Test-Path "webapp\package.json") {
        Write-Status "Installing webapp dependencies..." "INFO"
        Set-Location "webapp"
        npm install
        Set-Location ".."
        Write-Status "Webapp dependencies installed" "SUCCESS"
    }
}

function Initialize-Database {
    Write-Status "Initializing database..." "INFO"
    
    # Start database service
    docker-compose up -d db
    
    # Wait for database to be ready
    $retries = 0
    while ($retries -lt 30) {
        try {
            $result = docker-compose exec -T db pg_isready -U sentinel
            if ($LASTEXITCODE -eq 0) {
                Write-Status "Database is ready" "SUCCESS"
                break
            }
        } catch {
            # Continue waiting
        }
        Start-Sleep -Seconds 2
        $retries++
    }
    
    if ($retries -eq 30) {
        Write-Status "Database failed to start" "ERROR"
        return
    }
    
    # Run migrations if they exist
    if (Test-Path "db\init.sql") {
        Write-Status "Running database initialization..." "INFO"
        Get-Content "db\init.sql" | docker-compose exec -T db psql -U sentinel -d sentinel
        Write-Status "Database initialized" "SUCCESS"
    }
}

function Validate-Setup {
    Write-Status "Validating setup..." "INFO"
    
    # Check if all services can start
    Write-Status "Starting all services..." "INFO"
    docker-compose up -d
    
    # Wait and check health
    Start-Sleep -Seconds 30
    
    $services = @{
        "Database" = "docker-compose exec -T db pg_isready -U sentinel"
        "RabbitMQ" = "docker-compose exec -T rabbitmq rabbitmq-diagnostics check_port_connectivity"
        "Orchestrator" = "curl -f http://localhost:3000/health"
        "Webapp" = "curl -f http://localhost:8080"
    }
    
    $allHealthy = $true
    foreach ($service in $services.GetEnumerator()) {
        try {
            Invoke-Expression $service.Value | Out-Null
            Write-Status "$($service.Key) is healthy" "SUCCESS"
        } catch {
            Write-Status "$($service.Key) is not responding" "WARNING"
            $allHealthy = $false
        }
    }
    
    if ($allHealthy) {
        Write-Status "All services are running correctly!" "SUCCESS"
    } else {
        Write-Status "Some services are not responding. Check logs with: docker-compose logs" "WARNING"
    }
}

function Show-NextSteps {
    Write-Host "`n=== Setup Complete! ===" -ForegroundColor Green
    Write-Host "Next steps:" -ForegroundColor Yellow
    Write-Host "1. Start all services: docker-compose up -d" -ForegroundColor White
    Write-Host "2. Access webapp: http://localhost:8080" -ForegroundColor White
    Write-Host "3. Access API: http://localhost:3000" -ForegroundColor White
    Write-Host "4. Access RabbitMQ Management: http://localhost:15672 (sentinel/sentinel)" -ForegroundColor White
    Write-Host "`nFor development:" -ForegroundColor Yellow
    Write-Host "- Run tests: .\scripts\test-integration.ps1" -ForegroundColor White
    Write-Host "- Deploy: .\scripts\deploy.ps1 -Environment dev -Action deploy" -ForegroundColor White
    Write-Host "- Monitor: .\scripts\monitor.ps1" -ForegroundColor White
}

# Main execution
Write-Host "=== Sentinel.AI Setup Script ===" -ForegroundColor Green
Write-Host "Mode: $Mode" -ForegroundColor Cyan

try {
    Install-Prerequisites
    Setup-Environment
    
    if ($Mode -eq "dev") {
        Setup-DevelopmentTools
    }
    
    if ($Mode -ne "minimal") {
        Initialize-Database
        Validate-Setup
    }
    
    Show-NextSteps
    
} catch {
    Write-Status "Setup failed: $($_.Exception.Message)" "ERROR"
    exit 1
}

Write-Status "Setup completed successfully!" "SUCCESS"