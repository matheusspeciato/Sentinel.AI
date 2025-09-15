#!/usr/bin/env powershell

Write-Host "=== Sentinel.AI - Setup e Teste de Integração ===" -ForegroundColor Green

# Verificar se Docker está funcionando
Write-Host "`nVerificando Docker..." -ForegroundColor Yellow
try {
    docker --version
    Write-Host "✓ Docker encontrado" -ForegroundColor Green
} catch {
    Write-Host "✗ Docker não encontrado. Instale o Docker primeiro." -ForegroundColor Red
    exit 1
}

# Verificar se docker-compose está funcionando  
Write-Host "`nVerificando Docker Compose..." -ForegroundColor Yellow
try {
    docker-compose --version
    Write-Host "✓ Docker Compose encontrado" -ForegroundColor Green
} catch {
    Write-Host "✗ Docker Compose não encontrado." -ForegroundColor Red
    exit 1
}

# Subir serviços
Write-Host "`nSubindo serviços..." -ForegroundColor Yellow
docker-compose up -d

# Aguardar serviços ficarem prontos
Write-Host "`nAguardando serviços ficarem prontos..." -ForegroundColor Yellow
Start-Sleep -Seconds 30

# Testar API do Orchestrator
Write-Host "`nTestando API do Orchestrator..." -ForegroundColor Yellow
try {
    $health = Invoke-RestMethod -Uri "http://localhost:3000/health" -Method Get
    if ($health.status -eq "ok") {
        Write-Host "✓ API do Orchestrator funcionando" -ForegroundColor Green
    }
} catch {
    Write-Host "✗ API do Orchestrator falhou" -ForegroundColor Red
}

# Testar criação de ativo
Write-Host "`nTestando criação de ativo..." -ForegroundColor Yellow
try {
    $asset = @{
        name = "test-website"
        type = "web"
        tags = @("test", "demo")
    } | ConvertTo-Json
    
    $result = Invoke-RestMethod -Uri "http://localhost:3000/assets" -Method Post -Body $asset -ContentType "application/json"
    Write-Host "✓ Ativo criado com ID: $($result.id)" -ForegroundColor Green
} catch {
    Write-Host "✗ Falha ao criar ativo" -ForegroundColor Red
}

# Testar agendamento de scan
Write-Host "`nTestando agendamento de scan..." -ForegroundColor Yellow
try {
    $scan = @{
        asset_id = 1
        type = "web_scan"
        target = "https://httpbin.org"
    } | ConvertTo-Json
    
    $result = Invoke-RestMethod -Uri "http://localhost:3000/scan" -Method Post -Body $scan -ContentType "application/json"
    Write-Host "✓ Scan agendado: $($result.status)" -ForegroundColor Green
} catch {
    Write-Host "✗ Falha ao agendar scan" -ForegroundColor Red
}

Write-Host "`n=== Teste de Integração Concluído ===" -ForegroundColor Green
Write-Host "`nServiços disponíveis:" -ForegroundColor Cyan
Write-Host "- API: http://localhost:3000" -ForegroundColor White
Write-Host "- Webapp: http://localhost:8080" -ForegroundColor White  
Write-Host "- RabbitMQ Management: http://localhost:15672 (sentinel/sentinel)" -ForegroundColor White
Write-Host "- PostgreSQL: localhost:5432 (sentinel/sentinel)" -ForegroundColor White