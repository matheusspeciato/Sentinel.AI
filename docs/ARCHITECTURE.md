# Sentinel.AI Architecture Overview

This document provides a comprehensive overview of the Sentinel.AI architecture, including system design, component interactions, and technical decisions.

## System Overview

Sentinel.AI is a distributed security assessment platform built using microservices architecture. The system is designed for scalability, reliability, and extensibility.

```mermaid
graph TB
    subgraph "Frontend Layer"
        WEB[Web Application<br/>React + TypeScript]
        API_DOCS[API Documentation<br/>Swagger/OpenAPI]
    end
    
    subgraph "API Gateway"
        NGINX[Nginx<br/>Load Balancer]
    end
    
    subgraph "Application Layer"
        ORCH[Orchestrator<br/>NestJS + TypeScript]
        RISK[Risk Engine<br/>TypeScript]
        AI[AI Advisor<br/>TypeScript]
    end
    
    subgraph "Worker Layer"
        WORKER1[Scanner Worker 1<br/>Python]
        WORKER2[Scanner Worker 2<br/>Python]
        WORKERN[Scanner Worker N<br/>Python]
    end
    
    subgraph "Data Layer"
        DB[(PostgreSQL<br/>Primary Database)]
        EVIDENCE[Evidence Vault<br/>Encrypted Storage]
    end
    
    subgraph "Message Layer"
        QUEUE[RabbitMQ<br/>Task Queue]
    end
    
    subgraph "Monitoring"
        METRICS[Prometheus<br/>Metrics]
        LOGS[ELK Stack<br/>Logging]
        GRAFANA[Grafana<br/>Dashboards]
    end
    
    WEB --> NGINX
    API_DOCS --> NGINX
    NGINX --> ORCH
    
    ORCH --> RISK
    ORCH --> AI
    ORCH --> DB
    ORCH --> QUEUE
    ORCH --> EVIDENCE
    
    QUEUE --> WORKER1
    QUEUE --> WORKER2
    QUEUE --> WORKERN
    
    WORKER1 --> DB
    WORKER2 --> DB
    WORKERN --> DB
    
    WORKER1 --> EVIDENCE
    WORKER2 --> EVIDENCE
    WORKERN --> EVIDENCE
    
    ORCH --> METRICS
    WORKER1 --> METRICS
    WORKER2 --> METRICS
    
    METRICS --> GRAFANA
    LOGS --> GRAFANA
```

## Core Components

### 1. Orchestrator (NestJS)

The central API server that coordinates all system operations.

**Responsibilities:**
- Expose REST API endpoints
- Manage asset and finding lifecycles
- Schedule and monitor scan tasks
- Handle user authentication and authorization
- Coordinate with risk engine and AI advisor

**Key Features:**
- TypeScript for type safety
- NestJS framework for enterprise-grade APIs
- TypeORM for database operations
- JWT-based authentication
- Swagger/OpenAPI documentation
- Health checks and metrics

**Architecture:**
```typescript
@Module({
  imports: [
    TypeOrmModule.forRoot(databaseConfig),
    AuthModule,
    AssetsModule,
    FindingsModule,
    ScansModule,
    TasksModule,
    RiskEngineModule,
    AIAdvisorModule
  ]
})
export class AppModule {}
```

### 2. Scanner Workers (Python)

Distributed workers that perform security assessments.

**Responsibilities:**
- Execute security scans
- Process scan tasks from queue
- Generate structured findings
- Store evidence and artifacts
- Report scan progress and results

**Key Features:**
- Python for security tool integration
- Celery for distributed task processing
- Plugin architecture for extensibility
- Concurrent scan execution
- Evidence collection and encryption

**Worker Types:**
- **Web Scanner**: HTTP headers, vulnerabilities, misconfigurations
- **Network Scanner**: Port scans, service detection, network mapping
- **Code Scanner**: Static analysis, dependency scanning, secrets detection
- **Cloud Scanner**: Cloud security posture, compliance checks

### 3. Web Application (React)

Modern web interface for security teams.

**Responsibilities:**
- Provide intuitive user interface
- Display security dashboards
- Manage assets and findings
- Configure scan policies
- Generate and export reports

**Key Features:**
- React with TypeScript
- Tailwind CSS for styling
- Real-time updates via WebSockets
- Responsive design
- Interactive dashboards
- Export capabilities

### 4. Risk Engine

Intelligent risk assessment and scoring system.

**Responsibilities:**
- Calculate risk scores for assets
- Normalize vulnerability data
- Apply business context
- Generate risk reports
- Provide risk-based prioritization

**Risk Calculation Algorithm:**
```typescript
interface RiskFactors {
  vulnerabilityCount: number;
  severityDistribution: SeverityMap;
  assetCriticality: CriticalityLevel;
  exposureLevel: ExposureLevel;
  complianceGaps: ComplianceGap[];
}

function calculateRisk(factors: RiskFactors): RiskScore {
  const baseScore = calculateBaseScore(factors.vulnerabilityCount, factors.severityDistribution);
  const contextualScore = applyBusinessContext(baseScore, factors.assetCriticality);
  const exposureMultiplier = getExposureMultiplier(factors.exposureLevel);
  const complianceDeduction = calculateComplianceImpact(factors.complianceGaps);
  
  return normalizeScore(contextualScore * exposureMultiplier - complianceDeduction);
}
```

### 5. AI Advisor

Machine learning-powered analysis and recommendations.

**Responsibilities:**
- Analyze security findings patterns
- Generate remediation recommendations
- Provide threat intelligence context
- Create executive summaries
- Suggest security improvements

**Capabilities:**
- Natural language processing for findings analysis
- Integration with threat intelligence feeds
- Automated report generation
- Contextual recommendations
- Trend analysis and predictions

### 6. Evidence Vault

Secure storage system for security evidence and artifacts.

**Responsibilities:**
- Store security evidence securely
- Manage encryption and access control
- Provide audit trails
- Handle retention policies
- Enable evidence correlation

**Security Features:**
- End-to-end encryption (AES-256)
- Role-based access control
- Immutable audit logs
- Retention policy enforcement
- Data integrity verification

## Data Architecture

### Database Schema

```sql
-- Core entities
CREATE TABLE assets (
    id UUID PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL,
    url VARCHAR(500),
    status VARCHAR(50) DEFAULT 'active',
    metadata JSONB,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    asset_id UUID REFERENCES assets(id),
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL,
    confidence VARCHAR(20) NOT NULL,
    cvss_score DECIMAL(3,1),
    cwe_id VARCHAR(20),
    status VARCHAR(50) DEFAULT 'new',
    sarif_data JSONB,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE scans (
    id UUID PRIMARY KEY,
    asset_id UUID REFERENCES assets(id),
    scan_type VARCHAR(100) NOT NULL,
    status VARCHAR(50) DEFAULT 'queued',
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    configuration JSONB,
    results JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX idx_findings_asset_id ON findings(asset_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_status ON findings(status);
CREATE INDEX idx_scans_asset_id ON scans(asset_id);
CREATE INDEX idx_scans_status ON scans(status);
```

### Message Queue Architecture

```yaml
# RabbitMQ configuration
exchanges:
  - name: sentinel.scans
    type: topic
    durable: true

queues:
  - name: scan.web
    exchange: sentinel.scans
    routing_key: scan.web.*
    durable: true
    
  - name: scan.network
    exchange: sentinel.scans
    routing_key: scan.network.*
    durable: true
    
  - name: scan.code
    exchange: sentinel.scans
    routing_key: scan.code.*
    durable: true

  - name: priority.scans
    exchange: sentinel.scans
    routing_key: scan.*.priority
    durable: true
    arguments:
      x-max-priority: 10
```

## Security Architecture

### Authentication & Authorization

```typescript
interface SecurityContext {
  user: User;
  roles: Role[];
  permissions: Permission[];
  tenantId?: string;
}

// JWT-based authentication
const authStrategy = new JwtStrategy({
  jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
  secretOrKey: process.env.JWT_SECRET,
  validate: async (payload: JwtPayload) => {
    return await this.userService.validateUser(payload);
  }
});

// Role-based access control
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin', 'security_analyst')
@Controller('assets')
export class AssetsController {
  // ...
}
```

### Data Encryption

```typescript
// Evidence encryption
class EncryptionManager {
  private fernet: Fernet;
  
  constructor(key: string) {
    this.fernet = new Fernet(key);
  }
  
  encrypt(data: Buffer): Buffer {
    return this.fernet.encrypt(data);
  }
  
  decrypt(encryptedData: Buffer): Buffer {
    return this.fernet.decrypt(encryptedData);
  }
}

// Database encryption for sensitive fields
@Entity()
export class Finding {
  @Column({
    type: 'text',
    transformer: new EncryptionTransformer()
  })
  sensitive_data: string;
}
```

### Network Security

```yaml
# Network segmentation
networks:
  frontend:
    driver: bridge
    ipam:
      config:
        - subnet: 172.20.0.0/24
  
  backend:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.21.0.0/24
  
  database:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.22.0.0/24
```

## Scalability Design

### Horizontal Scaling

**Stateless Components:**
- Orchestrator: Can run multiple instances behind load balancer
- Workers: Auto-scaling based on queue length
- Web application: Multiple replicas with session affinity

**Load Balancing:**
```nginx
upstream orchestrator {
    least_conn;
    server orchestrator1:3000 weight=1;
    server orchestrator2:3000 weight=1;
    server orchestrator3:3000 weight=1;
    
    # Health check
    keepalive 32;
}
```

### Vertical Scaling

**Resource Allocation:**
```yaml
services:
  orchestrator:
    deploy:
      resources:
        reservations:
          memory: 2G
          cpus: '1.0'
        limits:
          memory: 4G
          cpus: '2.0'
  
  worker:
    deploy:
      resources:
        reservations:
          memory: 4G
          cpus: '2.0'
        limits:
          memory: 8G
          cpus: '4.0'
```

### Auto-scaling

```yaml
# Kubernetes HPA
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: worker-hpa
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: worker
  minReplicas: 2
  maxReplicas: 20
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
  - type: Pods
    pods:
      metric:
        name: queue_length
      target:
        type: AverageValue
        averageValue: "5"
```

## Performance Optimization

### Database Optimization

```sql
-- Partitioning for large tables
CREATE TABLE findings_2023 PARTITION OF findings
FOR VALUES FROM ('2023-01-01') TO ('2024-01-01');

-- Materialized views for reporting
CREATE MATERIALIZED VIEW asset_risk_summary AS
SELECT 
    a.id,
    a.name,
    COUNT(f.id) as finding_count,
    AVG(f.cvss_score) as avg_cvss,
    MAX(f.created_at) as last_finding
FROM assets a
LEFT JOIN findings f ON a.id = f.asset_id
GROUP BY a.id, a.name;

-- Refresh schedule
SELECT cron.schedule('refresh-risk-summary', '0 * * * *', 
    'REFRESH MATERIALIZED VIEW asset_risk_summary;');
```

### Caching Strategy

```typescript
// Redis caching
@Injectable()
export class CacheService {
  constructor(private redis: Redis) {}
  
  async get<T>(key: string): Promise<T | null> {
    const value = await this.redis.get(key);
    return value ? JSON.parse(value) : null;
  }
  
  async set(key: string, value: any, ttl: number = 3600): Promise<void> {
    await this.redis.setex(key, ttl, JSON.stringify(value));
  }
}

// Application-level caching
@Controller('assets')
export class AssetsController {
  @Get()
  @CacheKey('assets:list')
  @CacheTTL(300) // 5 minutes
  async findAll() {
    return this.assetsService.findAll();
  }
}
```

### Background Processing

```python
# Celery configuration
from celery import Celery

app = Celery('sentinel-workers')
app.conf.update(
    broker_url='amqp://sentinel:password@rabbitmq:5672',
    result_backend='redis://redis:6379/0',
    task_serializer='json',
    accept_content=['json'],
    result_serializer='json',
    timezone='UTC',
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    worker_max_tasks_per_child=1000
)

@app.task(bind=True, max_retries=3)
def scan_asset(self, asset_id, scan_config):
    try:
        # Perform scan
        scanner = get_scanner(scan_config['type'])
        results = scanner.scan(asset_id, scan_config)
        return results
    except Exception as exc:
        self.retry(countdown=60, exc=exc)
```

## Monitoring & Observability

### Metrics Collection

```typescript
// Custom metrics
import { createPrometheusMetrics } from '@prometheus/client';

const metrics = {
  scanDuration: new Histogram({
    name: 'sentinel_scan_duration_seconds',
    help: 'Duration of security scans',
    labelNames: ['scan_type', 'asset_type']
  }),
  
  findingsCreated: new Counter({
    name: 'sentinel_findings_total',
    help: 'Total number of findings created',
    labelNames: ['severity', 'scanner']
  }),
  
  queueLength: new Gauge({
    name: 'sentinel_queue_length',
    help: 'Number of tasks in queue',
    labelNames: ['queue_name']
  })
};
```

### Health Checks

```typescript
@Controller('health')
export class HealthController {
  @Get()
  async check(): Promise<HealthStatus> {
    const checks = await Promise.all([
      this.checkDatabase(),
      this.checkQueue(),
      this.checkWorkers(),
      this.checkStorage()
    ]);
    
    return {
      status: checks.every(c => c.healthy) ? 'healthy' : 'unhealthy',
      timestamp: new Date().toISOString(),
      checks
    };
  }
  
  private async checkDatabase(): Promise<HealthCheck> {
    try {
      await this.dataSource.query('SELECT 1');
      return { name: 'database', healthy: true, responseTime: Date.now() };
    } catch (error) {
      return { name: 'database', healthy: false, error: error.message };
    }
  }
}
```

### Distributed Tracing

```typescript
import { trace, context } from '@opentelemetry/api';

const tracer = trace.getTracer('sentinel-orchestrator');

@Injectable()
export class ScanService {
  async startScan(assetId: string): Promise<Scan> {
    return tracer.startActiveSpan('scan.start', async (span) => {
      span.setAttributes({
        'asset.id': assetId,
        'service.name': 'orchestrator'
      });
      
      try {
        const scan = await this.createScan(assetId);
        await this.queueScanTask(scan);
        
        span.setStatus({ code: SpanStatusCode.OK });
        return scan;
      } catch (error) {
        span.setStatus({ 
          code: SpanStatusCode.ERROR, 
          message: error.message 
        });
        throw error;
      }
    });
  }
}
```

## Plugin Architecture

### Plugin Interface

```typescript
interface ScannerPlugin {
  name: string;
  version: string;
  supportedAssetTypes: AssetType[];
  
  scan(asset: Asset, config: ScanConfig): Promise<ScanResult>;
  validate(config: ScanConfig): ValidationResult;
  getDefaultConfig(): ScanConfig;
}

// Plugin registry
class PluginRegistry {
  private plugins = new Map<string, ScannerPlugin>();
  
  register(plugin: ScannerPlugin): void {
    this.plugins.set(plugin.name, plugin);
  }
  
  getPlugin(name: string): ScannerPlugin | undefined {
    return this.plugins.get(name);
  }
  
  getPluginsForAsset(assetType: AssetType): ScannerPlugin[] {
    return Array.from(this.plugins.values())
      .filter(p => p.supportedAssetTypes.includes(assetType));
  }
}
```

### Plugin Implementation

```python
from abc import ABC, abstractmethod
from typing import Dict, Any, List

class ScannerPlugin(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        pass
    
    @property
    @abstractmethod
    def version(self) -> str:
        pass
    
    @abstractmethod
    async def scan(self, asset: Asset, config: Dict[str, Any]) -> ScanResult:
        pass
    
    @abstractmethod
    def validate_config(self, config: Dict[str, Any]) -> bool:
        pass

# Example plugin
class NmapPlugin(ScannerPlugin):
    name = "nmap"
    version = "1.0.0"
    
    async def scan(self, asset: Asset, config: Dict[str, Any]) -> ScanResult:
        # Implement Nmap scanning logic
        command = self.build_nmap_command(asset, config)
        result = await self.execute_scan(command)
        return self.parse_results(result)
```

## Data Flow

### Scan Execution Flow

```mermaid
sequenceDiagram
    participant UI as Web UI
    participant API as Orchestrator
    participant Queue as RabbitMQ
    participant Worker as Scanner Worker
    participant DB as Database
    participant Evidence as Evidence Vault
    
    UI->>API: POST /scan (asset_id, config)
    API->>DB: Create scan record
    API->>Queue: Publish scan task
    API->>UI: Return scan_id
    
    Queue->>Worker: Deliver scan task
    Worker->>DB: Update scan status (running)
    Worker->>Worker: Execute security scan
    Worker->>Evidence: Store evidence/artifacts
    Worker->>DB: Create findings
    Worker->>DB: Update scan status (completed)
    Worker->>API: Send completion notification
    
    API->>UI: WebSocket notification
    UI->>API: GET /scans/{id}/results
    API->>DB: Fetch scan results
    API->>UI: Return results
```

### Risk Calculation Flow

```mermaid
flowchart TD
    A[New Finding Created] --> B[Extract CVSS Score]
    B --> C[Normalize Severity]
    C --> D[Apply Asset Context]
    D --> E[Calculate Base Risk]
    E --> F[Apply Business Factors]
    F --> G[Calculate Final Risk Score]
    G --> H[Update Asset Risk]
    H --> I[Trigger Risk Alerts]
    I --> J[Update Dashboards]
```

## Compliance Framework

### Framework Support

```typescript
interface ComplianceFramework {
  id: string;
  name: string;
  version: string;
  controls: Control[];
}

interface Control {
  id: string;
  title: string;
  description: string;
  requirements: Requirement[];
}

interface Requirement {
  id: string;
  description: string;
  mappings: FindingMapping[];
}

// Framework implementations
const frameworks = {
  owasp: new OWASPTop10Framework(),
  nist: new NISTCybersecurityFramework(),
  cis: new CISControlsFramework(),
  iso27001: new ISO27001Framework(),
  pci: new PCIDSSFramework()
};
```

### Compliance Mapping

```typescript
class ComplianceMapper {
  mapFindingToControls(finding: Finding): ControlMapping[] {
    const mappings: ControlMapping[] = [];
    
    // OWASP Top 10 mapping
    if (finding.cwe_id === 'CWE-79') {
      mappings.push({
        framework: 'owasp',
        control: 'A03:2021-Injection',
        compliance_status: 'non_compliant'
      });
    }
    
    // NIST mapping
    if (finding.severity === 'critical') {
      mappings.push({
        framework: 'nist',
        control: 'PR.DS-6',
        compliance_status: 'non_compliant'
      });
    }
    
    return mappings;
  }
}
```

This architecture documentation provides a comprehensive overview of the Sentinel.AI system design, covering all major components, their interactions, and technical implementation details.