#!/usr/bin/env powershell
<#
.SYNOPSIS
    Deploy script for Sentinel.AI platform
    
.DESCRIPTION
    Automated deployment script with environment configuration,
    service health checks, and rollback capabilities.
    
.PARAMETER Environment
    Target environment: dev, staging, prod
    
.PARAMETER Action
    Action to perform: deploy, rollback, status
    
.EXAMPLE
    .\deploy.ps1 -Environment prod -Action deploy
#>

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("dev", "staging", "prod")]
    [string]$Environment,
    
    [Parameter(Mandatory=$true)]
    [ValidateSet("deploy", "rollback", "status")]
    [string]$Action
)

# Configuration
$ErrorActionPreference = "Stop"
$CONFIG_FILE = "config\environments\$Environment.env"
$BACKUP_DIR = "backups"
$LOG_FILE = "logs\deploy-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"

function Write-Log {
    param($Message, $Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"
    Write-Host $logEntry
    Add-Content -Path $LOG_FILE -Value $logEntry
}

function Test-Prerequisites {
    Write-Log "Checking prerequisites..." "INFO"
    
    # Check Docker
    try {
        $dockerVersion = docker --version
        Write-Log "Docker: $dockerVersion" "INFO"
    } catch {
        Write-Log "Docker not found. Please install Docker." "ERROR"
        exit 1
    }
    
    # Check Docker Compose
    try {
        $composeVersion = docker-compose --version
        Write-Log "Docker Compose: $composeVersion" "INFO"
    } catch {
        Write-Log "Docker Compose not found." "ERROR"
        exit 1
    }
    
    # Check configuration file
    if (-not (Test-Path $CONFIG_FILE)) {
        Write-Log "Configuration file not found: $CONFIG_FILE" "ERROR"
        exit 1
    }
}

function Backup-CurrentState {
    Write-Log "Creating backup..." "INFO"
    
    $backupName = "sentinel-ai-$Environment-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $backupPath = "$BACKUP_DIR\$backupName"
    
    # Create backup directory
    New-Item -ItemType Directory -Path $backupPath -Force | Out-Null
    
    # Backup database
    Write-Log "Backing up database..." "INFO"
    docker-compose exec -T db pg_dump -U sentinel sentinel > "$backupPath\database.sql"
    
    # Backup configuration
    Copy-Item -Path $CONFIG_FILE -Destination "$backupPath\config.env"
    
    # Save current image tags
    docker images --format "table {{.Repository}}:{{.Tag}}" | grep sentinel > "$backupPath\images.txt"
    
    Write-Log "Backup created: $backupPath" "INFO"
    return $backupPath
}

function Deploy-Services {
    Write-Log "Starting deployment to $Environment..." "INFO"
    
    # Load environment configuration
    Get-Content $CONFIG_FILE | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
        }
    }
    
    # Pull latest images
    Write-Log "Pulling latest images..." "INFO"
    docker-compose pull
    
    # Deploy services
    Write-Log "Deploying services..." "INFO"
    docker-compose up -d --remove-orphans
    
    # Wait for services to be ready
    Test-ServiceHealth
}

function Test-ServiceHealth {
    Write-Log "Testing service health..." "INFO"
    
    $services = @(
        @{Name="Database"; Url="http://localhost:5432"; MaxRetries=30},
        @{Name="RabbitMQ"; Url="http://localhost:15672"; MaxRetries=20},
        @{Name="Orchestrator"; Url="http://localhost:3000/health"; MaxRetries=20},
        @{Name="Webapp"; Url="http://localhost:8080"; MaxRetries=15}
    )
    
    foreach ($service in $services) {
        Write-Log "Checking $($service.Name)..." "INFO"
        
        $retries = 0
        $healthy = $false
        
        while ($retries -lt $service.MaxRetries -and -not $healthy) {
            try {
                if ($service.Name -eq "Database") {
                    # Check database connection
                    $result = docker-compose exec -T db pg_isready -U sentinel
                    $healthy = $LASTEXITCODE -eq 0
                } elseif ($service.Name -eq "RabbitMQ") {
                    # Check RabbitMQ management interface
                    $response = Invoke-WebRequest -Uri $service.Url -TimeoutSec 5 -ErrorAction Stop
                    $healthy = $response.StatusCode -eq 200
                } else {
                    # Check HTTP endpoints
                    $response = Invoke-WebRequest -Uri $service.Url -TimeoutSec 5 -ErrorAction Stop
                    $healthy = $response.StatusCode -eq 200
                }
                
                if ($healthy) {
                    Write-Log "$($service.Name) is healthy" "INFO"
                } else {
                    Start-Sleep -Seconds 2
                    $retries++
                }
            } catch {
                Start-Sleep -Seconds 2
                $retries++
            }
        }
        
        if (-not $healthy) {
            Write-Log "$($service.Name) failed health check after $($service.MaxRetries) retries" "ERROR"
            return $false
        }
    }
    
    Write-Log "All services are healthy" "INFO"
    return $true
}

function Rollback-Deployment {
    param($BackupPath)
    
    Write-Log "Rolling back deployment..." "WARNING"
    
    # Stop current services
    docker-compose down
    
    # Restore database
    if (Test-Path "$BackupPath\database.sql") {
        Write-Log "Restoring database..." "INFO"
        docker-compose up -d db
        Start-Sleep -Seconds 10
        Get-Content "$BackupPath\database.sql" | docker-compose exec -T db psql -U sentinel
    }
    
    # Restore configuration
    if (Test-Path "$BackupPath\config.env") {
        Copy-Item -Path "$BackupPath\config.env" -Destination $CONFIG_FILE -Force
    }
    
    # Restart services
    docker-compose up -d
    
    Write-Log "Rollback completed" "INFO"
}

function Get-DeploymentStatus {
    Write-Log "Getting deployment status..." "INFO"
    
    # Service status
    Write-Host "`n=== Service Status ===" -ForegroundColor Yellow
    docker-compose ps
    
    # Resource usage
    Write-Host "`n=== Resource Usage ===" -ForegroundColor Yellow
    docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.BlockIO}}"
    
    # Recent logs
    Write-Host "`n=== Recent Logs ===" -ForegroundColor Yellow
    docker-compose logs --tail=10
}

# Main execution
Write-Host "=== Sentinel.AI Deployment Script ===" -ForegroundColor Green
Write-Host "Environment: $Environment" -ForegroundColor Cyan
Write-Host "Action: $Action" -ForegroundColor Cyan

# Create directories
New-Item -ItemType Directory -Path $BACKUP_DIR -Force | Out-Null
New-Item -ItemType Directory -Path "logs" -Force | Out-Null

try {
    Test-Prerequisites
    
    switch ($Action) {
        "deploy" {
            $backupPath = Backup-CurrentState
            Deploy-Services
            
            if (-not (Test-ServiceHealth)) {
                Write-Log "Deployment failed health checks, rolling back..." "ERROR"
                Rollback-Deployment -BackupPath $backupPath
                exit 1
            }
            
            Write-Log "Deployment completed successfully" "INFO"
        }
        
        "rollback" {
            $latestBackup = Get-ChildItem $BACKUP_DIR | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($latestBackup) {
                Rollback-Deployment -BackupPath $latestBackup.FullName
            } else {
                Write-Log "No backup found for rollback" "ERROR"
                exit 1
            }
        }
        
        "status" {
            Get-DeploymentStatus
        }
    }
    
} catch {
    Write-Log "Deployment failed: $($_.Exception.Message)" "ERROR"
    exit 1
}

Write-Host "`n=== Deployment completed ===" -ForegroundColor Green