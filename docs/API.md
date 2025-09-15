# Sentinel.AI API Documentation

## Overview

The Sentinel.AI API provides comprehensive security assessment capabilities through RESTful endpoints. This documentation covers all available endpoints, request/response formats, and integration examples.

## Base URL

```
http://localhost:3000
```

## Authentication

*Currently, the API operates without authentication. Authentication will be implemented in future versions.*

## Response Format

All API responses follow a consistent format:

```json
{
  "success": true,
  "data": {},
  "message": "Operation completed successfully",
  "timestamp": "2023-12-07T10:30:00Z"
}
```

Error responses:
```json
{
  "success": false,
  "error": {
    "code": "ERROR_CODE",
    "message": "Error description",
    "details": {}
  },
  "timestamp": "2023-12-07T10:30:00Z"
}
```

## Assets API

### List Assets

Get all registered assets in the system.

**Endpoint:** `GET /assets`

**Query Parameters:**
- `limit` (optional): Number of assets to return (default: 50)
- `offset` (optional): Number of assets to skip (default: 0)
- `type` (optional): Filter by asset type (web, network, mobile, api)
- `status` (optional): Filter by status (active, inactive, scanning)

**Example Request:**
```bash
curl -X GET "http://localhost:3000/assets?limit=10&type=web"
```

**Example Response:**
```json
{
  "success": true,
  "data": {
    "assets": [
      {
        "id": "asset_001",
        "name": "Production Web App",
        "type": "web",
        "url": "https://app.example.com",
        "status": "active",
        "created_at": "2023-12-01T10:00:00Z",
        "updated_at": "2023-12-07T09:30:00Z",
        "metadata": {
          "framework": "React",
          "technology_stack": ["Node.js", "PostgreSQL"]
        }
      }
    ],
    "total": 25,
    "limit": 10,
    "offset": 0
  }
}
```

### Create Asset

Register a new asset for security assessment.

**Endpoint:** `POST /assets`

**Request Body:**
```json
{
  "name": "My Web Application",
  "type": "web",
  "url": "https://myapp.example.com",
  "description": "Production web application",
  "metadata": {
    "framework": "React",
    "version": "18.2.0",
    "environment": "production"
  }
}
```

**Example Response:**
```json
{
  "success": true,
  "data": {
    "id": "asset_002",
    "name": "My Web Application",
    "type": "web",
    "url": "https://myapp.example.com",
    "status": "active",
    "created_at": "2023-12-07T10:30:00Z"
  }
}
```

### Get Asset Details

Retrieve detailed information about a specific asset.

**Endpoint:** `GET /assets/{assetId}`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "id": "asset_001",
    "name": "Production Web App",
    "type": "web",
    "url": "https://app.example.com",
    "status": "active",
    "findings_count": 12,
    "last_scan": "2023-12-07T08:00:00Z",
    "risk_score": 7.5,
    "metadata": {},
    "scan_history": [
      {
        "scan_id": "scan_001",
        "started_at": "2023-12-07T08:00:00Z",
        "completed_at": "2023-12-07T08:15:00Z",
        "findings_count": 12,
        "status": "completed"
      }
    ]
  }
}
```

### Update Asset

Update asset information.

**Endpoint:** `PUT /assets/{assetId}`

**Request Body:**
```json
{
  "name": "Updated Application Name",
  "description": "Updated description",
  "metadata": {
    "version": "2.0.0"
  }
}
```

### Delete Asset

Remove an asset from the system.

**Endpoint:** `DELETE /assets/{assetId}`

## Findings API

### List Findings

Get security findings for assets.

**Endpoint:** `GET /findings`

**Query Parameters:**
- `asset_id` (optional): Filter by asset ID
- `severity` (optional): Filter by severity (critical, high, medium, low, info)
- `status` (optional): Filter by status (new, investigating, resolved, false_positive)
- `limit` (optional): Number of findings to return (default: 50)
- `offset` (optional): Number of findings to skip (default: 0)

**Example Request:**
```bash
curl -X GET "http://localhost:3000/findings?asset_id=asset_001&severity=high"
```

**Example Response:**
```json
{
  "success": true,
  "data": {
    "findings": [
      {
        "id": "finding_001",
        "asset_id": "asset_001",
        "title": "Cross-Site Scripting (XSS)",
        "description": "Reflected XSS vulnerability found in search parameter",
        "severity": "high",
        "confidence": "high",
        "status": "new",
        "cvss_score": 7.2,
        "cwe_id": "CWE-79",
        "location": {
          "url": "https://app.example.com/search",
          "parameter": "q",
          "method": "GET"
        },
        "evidence": [
          {
            "type": "http_request",
            "data": "GET /search?q=<script>alert(1)</script>"
          }
        ],
        "created_at": "2023-12-07T08:05:00Z",
        "scanner": "custom_xss_scanner"
      }
    ],
    "total": 12,
    "limit": 50,
    "offset": 0
  }
}
```

### Create Finding

Report a new security finding.

**Endpoint:** `POST /findings`

**Request Body:**
```json
{
  "asset_id": "asset_001",
  "title": "SQL Injection",
  "description": "SQL injection vulnerability in login form",
  "severity": "critical",
  "confidence": "high",
  "cvss_score": 9.1,
  "cwe_id": "CWE-89",
  "location": {
    "url": "https://app.example.com/login",
    "parameter": "username",
    "method": "POST"
  },
  "evidence": [
    {
      "type": "http_request",
      "data": "POST /login username=admin' OR '1'='1"
    }
  ],
  "scanner": "sqlmap"
}
```

### Get Finding Details

Retrieve detailed information about a specific finding.

**Endpoint:** `GET /findings/{findingId}`

### Update Finding Status

Update the status of a finding.

**Endpoint:** `PATCH /findings/{findingId}/status`

**Request Body:**
```json
{
  "status": "resolved",
  "notes": "Fixed by implementing input validation"
}
```

## Scans API

### Start Scan

Initiate a security scan for an asset.

**Endpoint:** `POST /scan`

**Request Body:**
```json
{
  "asset_id": "asset_001",
  "scan_type": "web_headers",
  "configuration": {
    "deep_scan": true,
    "follow_redirects": true,
    "max_depth": 3
  }
}
```

**Example Response:**
```json
{
  "success": true,
  "data": {
    "scan_id": "scan_002",
    "asset_id": "asset_001",
    "status": "queued",
    "scan_type": "web_headers",
    "created_at": "2023-12-07T10:30:00Z",
    "estimated_duration": "5-10 minutes"
  }
}
```

### Get Scan Status

Check the status of a running scan.

**Endpoint:** `GET /scans/{scanId}/status`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "scan_id": "scan_002",
    "status": "running",
    "progress": 65,
    "findings_count": 8,
    "started_at": "2023-12-07T10:31:00Z",
    "estimated_completion": "2023-12-07T10:38:00Z"
  }
}
```

### List Scans

Get scan history.

**Endpoint:** `GET /scans`

**Query Parameters:**
- `asset_id` (optional): Filter by asset ID
- `status` (optional): Filter by status (queued, running, completed, failed)
- `scan_type` (optional): Filter by scan type

## System Health API

### Health Check

Check API health and system status.

**Endpoint:** `GET /health`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "status": "healthy",
    "version": "1.0.0",
    "uptime": 3600,
    "database": {
      "status": "connected",
      "response_time": "2ms"
    },
    "queue": {
      "status": "connected",
      "pending_tasks": 3
    },
    "workers": {
      "active": 2,
      "total": 4
    }
  }
}
```

### System Metrics

Get system performance metrics.

**Endpoint:** `GET /metrics`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "assets": {
      "total": 25,
      "active": 22,
      "scanning": 1
    },
    "findings": {
      "total": 156,
      "critical": 3,
      "high": 12,
      "medium": 45,
      "low": 96
    },
    "scans": {
      "today": 8,
      "this_week": 45,
      "this_month": 180
    }
  }
}
```

## Tasks API

### List Tasks

Get system task queue status.

**Endpoint:** `GET /tasks`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "tasks": [
      {
        "id": "task_001",
        "type": "web_scan",
        "asset_id": "asset_001",
        "status": "running",
        "created_at": "2023-12-07T10:30:00Z",
        "worker": "worker_01"
      }
    ],
    "queue_stats": {
      "pending": 2,
      "running": 1,
      "completed": 45,
      "failed": 1
    }
  }
}
```

## Risk Engine API

### Get Risk Assessment

Get risk assessment for an asset.

**Endpoint:** `GET /assets/{assetId}/risk`

**Example Response:**
```json
{
  "success": true,
  "data": {
    "asset_id": "asset_001",
    "overall_risk": 7.5,
    "risk_level": "high",
    "factors": {
      "vulnerability_count": 8.0,
      "severity_distribution": 7.2,
      "asset_criticality": 6.8,
      "exposure_level": 8.5
    },
    "recommendations": [
      "Address critical vulnerabilities immediately",
      "Implement web application firewall",
      "Regular security assessments"
    ],
    "calculated_at": "2023-12-07T10:30:00Z"
  }
}
```

## AI Advisor API

### Get Analysis

Get AI-powered analysis of findings.

**Endpoint:** `POST /ai/analyze`

**Request Body:**
```json
{
  "finding_ids": ["finding_001", "finding_002"],
  "analysis_type": "remediation"
}
```

**Example Response:**
```json
{
  "success": true,
  "data": {
    "analysis": {
      "summary": "Multiple XSS vulnerabilities detected",
      "impact": "High risk of data theft and session hijacking",
      "remediation": [
        "Implement proper input validation",
        "Use Content Security Policy",
        "Encode output data"
      ],
      "references": [
        "https://owasp.org/www-community/attacks/xss/",
        "https://cwe.mitre.org/data/definitions/79.html"
      ]
    },
    "confidence": 0.92
  }
}
```

## Error Codes

| Code | Description |
|------|-------------|
| `ASSET_NOT_FOUND` | Asset with specified ID not found |
| `FINDING_NOT_FOUND` | Finding with specified ID not found |
| `SCAN_NOT_FOUND` | Scan with specified ID not found |
| `VALIDATION_ERROR` | Request validation failed |
| `SCAN_IN_PROGRESS` | Cannot modify asset while scan is running |
| `QUEUE_FULL` | Task queue is at capacity |
| `WORKER_UNAVAILABLE` | No workers available to process scan |
| `DATABASE_ERROR` | Database operation failed |
| `INTERNAL_ERROR` | Unexpected server error |

## Rate Limiting

The API implements rate limiting to ensure fair usage:

- **Scan requests**: 10 per minute per IP
- **General API calls**: 100 per minute per IP
- **Bulk operations**: 5 per minute per IP

Rate limit headers are included in all responses:
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1701936000
```

## Webhooks

Sentinel.AI supports webhooks for real-time notifications:

### Configuration

Configure webhooks through the API:

**Endpoint:** `POST /webhooks`

**Request Body:**
```json
{
  "url": "https://your-app.com/webhook",
  "events": ["scan.completed", "finding.created"],
  "secret": "your-webhook-secret"
}
```

### Events

- `scan.started` - Scan has been initiated
- `scan.completed` - Scan has finished
- `scan.failed` - Scan encountered an error
- `finding.created` - New finding discovered
- `finding.updated` - Finding status changed
- `asset.created` - New asset registered
- `asset.updated` - Asset information changed

### Payload Example

```json
{
  "event": "scan.completed",
  "timestamp": "2023-12-07T10:45:00Z",
  "data": {
    "scan_id": "scan_002",
    "asset_id": "asset_001",
    "findings_count": 5,
    "duration": 420
  }
}
```

## Integration Examples

### Python SDK

```python
import requests

class SentinelClient:
    def __init__(self, base_url="http://localhost:3000"):
        self.base_url = base_url
    
    def create_asset(self, name, url, asset_type="web"):
        response = requests.post(f"{self.base_url}/assets", json={
            "name": name,
            "url": url,
            "type": asset_type
        })
        return response.json()
    
    def start_scan(self, asset_id, scan_type="web_headers"):
        response = requests.post(f"{self.base_url}/scan", json={
            "asset_id": asset_id,
            "scan_type": scan_type
        })
        return response.json()
    
    def get_findings(self, asset_id=None, severity=None):
        params = {}
        if asset_id:
            params["asset_id"] = asset_id
        if severity:
            params["severity"] = severity
        
        response = requests.get(f"{self.base_url}/findings", params=params)
        return response.json()

# Usage
client = SentinelClient()
asset = client.create_asset("My App", "https://myapp.com")
scan = client.start_scan(asset["data"]["id"])
findings = client.get_findings(asset_id=asset["data"]["id"])
```

### cURL Examples

```bash
# Create asset
curl -X POST http://localhost:3000/assets \
  -H "Content-Type: application/json" \
  -d '{"name":"Test App","url":"https://test.com","type":"web"}'

# Start scan
curl -X POST http://localhost:3000/scan \
  -H "Content-Type: application/json" \
  -d '{"asset_id":"asset_001","scan_type":"web_headers"}'

# Get findings
curl -X GET "http://localhost:3000/findings?asset_id=asset_001&severity=high"
```

## OpenAPI Specification

The complete OpenAPI 3.0 specification is available at:
```
GET /api-docs
```

This provides machine-readable API documentation that can be imported into tools like Postman or used to generate client SDKs.