#!/usr/bin/env powershell
<#
.SYNOPSIS
    Monitoring script for Sentinel.AI platform
    
.DESCRIPTION
    Real-time monitoring of services, resources, and performance metrics
    with alerting capabilities and health checks.
    
.PARAMETER Mode
    Monitoring mode: dashboard, alerts, logs, metrics
    
.PARAMETER Duration
    Monitoring duration in seconds (0 = continuous)
    
.EXAMPLE
    .\monitor.ps1 -Mode dashboard -Duration 60
#>

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("dashboard", "alerts", "logs", "metrics")]
    [string]$Mode = "dashboard",
    
    [Parameter(Mandatory=$false)]
    [int]$Duration = 0
)

$ErrorActionPreference = "Stop"

function Get-ServiceStatus {
    $services = docker-compose ps --format json | ConvertFrom-Json
    $status = @()
    
    foreach ($service in $services) {
        $status += @{
            Name = $service.Name
            Status = $service.State
            Health = if ($service.Health) { $service.Health } else { "N/A" }
            Ports = $service.Ports
        }
    }
    
    return $status
}

function Get-ResourceMetrics {
    $stats = docker stats --no-stream --format json | ConvertFrom-Json
    $metrics = @()
    
    foreach ($stat in $stats) {
        $metrics += @{
            Container = $stat.Name
            CPU = $stat.CPUPerc
            Memory = $stat.MemUsage
            MemoryPercent = $stat.MemPerc
            NetworkIO = $stat.NetIO
            BlockIO = $stat.BlockIO
        }
    }
    
    return $metrics
}

function Test-ServiceHealth {
    $healthChecks = @{
        "Database" = {
            try {
                $result = docker-compose exec -T db pg_isready -U sentinel
                return $LASTEXITCODE -eq 0
            } catch { return $false }
        }
        "RabbitMQ" = {
            try {
                $response = Invoke-WebRequest -Uri "http://localhost:15672" -TimeoutSec 5 -ErrorAction Stop
                return $response.StatusCode -eq 200
            } catch { return $false }
        }
        "Orchestrator" = {
            try {
                $response = Invoke-WebRequest -Uri "http://localhost:3000/health" -TimeoutSec 5 -ErrorAction Stop
                return $response.StatusCode -eq 200
            } catch { return $false }
        }
        "Webapp" = {
            try {
                $response = Invoke-WebRequest -Uri "http://localhost:8080" -TimeoutSec 5 -ErrorAction Stop
                return $response.StatusCode -eq 200
            } catch { return $false }
        }
    }
    
    $results = @{}
    foreach ($check in $healthChecks.GetEnumerator()) {
        $results[$check.Key] = & $check.Value
    }
    
    return $results
}

function Show-Dashboard {
    Clear-Host
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    
    Write-Host "=== Sentinel.AI Monitoring Dashboard ===" -ForegroundColor Green
    Write-Host "Timestamp: $timestamp" -ForegroundColor Gray
    Write-Host ""
    
    # Service Status
    Write-Host "📊 Service Status:" -ForegroundColor Yellow
    $services = Get-ServiceStatus
    foreach ($service in $services) {
        $statusColor = if ($service.Status -eq "running") { "Green" } else { "Red" }
        Write-Host "  $($service.Name): $($service.Status)" -ForegroundColor $statusColor
    }
    Write-Host ""
    
    # Health Checks
    Write-Host "🏥 Health Checks:" -ForegroundColor Yellow
    $healthResults = Test-ServiceHealth
    foreach ($health in $healthResults.GetEnumerator()) {
        $healthColor = if ($health.Value) { "Green" } else { "Red" }
        $healthStatus = if ($health.Value) { "Healthy" } else { "Unhealthy" }
        Write-Host "  $($health.Key): $healthStatus" -ForegroundColor $healthColor
    }
    Write-Host ""
    
    # Resource Usage
    Write-Host "💻 Resource Usage:" -ForegroundColor Yellow
    $metrics = Get-ResourceMetrics
    foreach ($metric in $metrics) {
        Write-Host "  $($metric.Container):" -ForegroundColor White
        Write-Host "    CPU: $($metric.CPU)" -ForegroundColor Cyan
        Write-Host "    Memory: $($metric.Memory) ($($metric.MemoryPercent))" -ForegroundColor Cyan
        Write-Host "    Network I/O: $($metric.NetworkIO)" -ForegroundColor Cyan
    }
    Write-Host ""
    
    # Queue Status (RabbitMQ)
    try {
        $queueInfo = docker-compose exec -T rabbitmq rabbitmqctl list_queues name messages consumers | Select-Object -Skip 1
        if ($queueInfo) {
            Write-Host "🔄 Message Queues:" -ForegroundColor Yellow
            foreach ($line in $queueInfo) {
                if ($line.Trim()) {
                    Write-Host "  $line" -ForegroundColor Cyan
                }
            }
            Write-Host ""
        }
    } catch {
        Write-Host "🔄 Message Queues: Unable to fetch queue status" -ForegroundColor Red
        Write-Host ""
    }
    
    # Recent Errors
    Write-Host "⚠️  Recent Logs (last 5 lines):" -ForegroundColor Yellow
    try {
        $logs = docker-compose logs --tail=5 --no-color 2>&1
        foreach ($line in $logs) {
            if ($line -match "ERROR|WARN|error|warn") {
                Write-Host "  $line" -ForegroundColor Red
            } elseif ($line -match "INFO|info") {
                Write-Host "  $line" -ForegroundColor Gray
            }
        }
    } catch {
        Write-Host "  Unable to fetch logs" -ForegroundColor Red
    }
    
    Write-Host ""
    Write-Host "Press Ctrl+C to exit monitoring..." -ForegroundColor Gray
}

function Monitor-Alerts {
    $alertThresholds = @{
        CPULimit = 80.0
        MemoryLimit = 85.0
        DiskLimit = 90.0
    }
    
    Write-Host "🚨 Alert Monitoring Started" -ForegroundColor Yellow
    Write-Host "Thresholds: CPU > $($alertThresholds.CPULimit)%, Memory > $($alertThresholds.MemoryLimit)%, Disk > $($alertThresholds.DiskLimit)%" -ForegroundColor Gray
    Write-Host ""
    
    while ($true) {
        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        
        # Check health
        $healthResults = Test-ServiceHealth
        foreach ($health in $healthResults.GetEnumerator()) {
            if (-not $health.Value) {
                Write-Host "[$timestamp] 🚨 ALERT: $($health.Key) is unhealthy!" -ForegroundColor Red
            }
        }
        
        # Check resource usage
        $metrics = Get-ResourceMetrics
        foreach ($metric in $metrics) {
            $cpuValue = [float]($metric.CPU -replace '%', '')
            $memoryValue = [float]($metric.MemoryPercent -replace '%', '')
            
            if ($cpuValue -gt $alertThresholds.CPULimit) {
                Write-Host "[$timestamp] 🚨 HIGH CPU: $($metric.Container) at $($metric.CPU)" -ForegroundColor Red
            }
            
            if ($memoryValue -gt $alertThresholds.MemoryLimit) {
                Write-Host "[$timestamp] 🚨 HIGH MEMORY: $($metric.Container) at $($metric.MemoryPercent)" -ForegroundColor Red
            }
        }
        
        Start-Sleep -Seconds 10
    }
}

function Monitor-Logs {
    param($Service = $null)
    
    Write-Host "📋 Log Monitoring" -ForegroundColor Yellow
    if ($Service) {
        Write-Host "Following logs for: $Service" -ForegroundColor Gray
        docker-compose logs -f $Service
    } else {
        Write-Host "Following all service logs" -ForegroundColor Gray
        docker-compose logs -f
    }
}

function Show-Metrics {
    Write-Host "📈 Performance Metrics" -ForegroundColor Yellow
    Write-Host ""
    
    # Uptime
    $containers = docker ps --format "table {{.Names}}\t{{.Status}}"
    Write-Host "Container Uptime:" -ForegroundColor Cyan
    Write-Host $containers
    Write-Host ""
    
    # Disk usage
    Write-Host "Docker Disk Usage:" -ForegroundColor Cyan
    docker system df
    Write-Host ""
    
    # Network usage
    Write-Host "Network Statistics:" -ForegroundColor Cyan
    docker network ls
    Write-Host ""
    
    # Volume usage
    Write-Host "Volume Usage:" -ForegroundColor Cyan
    docker volume ls
    Write-Host ""
    
    # Database statistics
    try {
        Write-Host "Database Statistics:" -ForegroundColor Cyan
        $dbStats = docker-compose exec -T db psql -U sentinel -d sentinel -c "
            SELECT 
                schemaname,
                tablename,
                pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename)) as size
            FROM pg_tables 
            WHERE schemaname = 'public'
            ORDER BY pg_total_relation_size(schemaname||'.'||tablename) DESC;
        "
        Write-Host $dbStats
    } catch {
        Write-Host "Unable to fetch database statistics" -ForegroundColor Red
    }
}

# Main execution
Write-Host "=== Sentinel.AI Monitor ===" -ForegroundColor Green
Write-Host "Mode: $Mode" -ForegroundColor Cyan

if ($Duration -gt 0) {
    Write-Host "Duration: $Duration seconds" -ForegroundColor Cyan
}

try {
    switch ($Mode) {
        "dashboard" {
            if ($Duration -eq 0) {
                # Continuous monitoring
                while ($true) {
                    Show-Dashboard
                    Start-Sleep -Seconds 5
                }
            } else {
                # Timed monitoring
                $endTime = (Get-Date).AddSeconds($Duration)
                while ((Get-Date) -lt $endTime) {
                    Show-Dashboard
                    Start-Sleep -Seconds 5
                }
            }
        }
        
        "alerts" {
            Monitor-Alerts
        }
        
        "logs" {
            Monitor-Logs
        }
        
        "metrics" {
            Show-Metrics
        }
    }
    
} catch {
    Write-Host "Monitoring failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

Write-Host "`nMonitoring completed." -ForegroundColor Green