# Sentinel.AI Deployment Guide

This guide provides comprehensive instructions for deploying Sentinel.AI in various environments, from development to production.

## Quick Start (Development)

### Prerequisites

- **Docker Desktop** (Windows/macOS) or **Docker Engine** (Linux)
- **Docker Compose** v2.0+
- **Git** for cloning the repository
- **PowerShell** (Windows) or **Bash** (Linux/macOS)

### 1. Clone Repository

```bash
git clone https://github.com/your-org/sentinel-ai.git
cd sentinel-ai
```

### 2. Start Services

**Windows (PowerShell):**
```powershell
# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f
```

**Linux/macOS:**
```bash
# Start all services
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f
```

### 3. Verify Installation

Run the integration test script:

**Windows:**
```powershell
.\scripts\test-integration.ps1
```

**Linux/macOS:**
```bash
chmod +x scripts/test-integration.sh
./scripts/test-integration.sh
```

### 4. Access Interfaces

- **API Documentation**: http://localhost:3000/api-docs
- **Web Application**: http://localhost:8080
- **RabbitMQ Management**: http://localhost:15672 (sentinel/sentinel)
- **PostgreSQL**: localhost:5432 (sentinel/sentinel)

## Production Deployment

### Infrastructure Requirements

#### Minimum System Requirements

| Component | CPU | Memory | Storage | Network |
|-----------|-----|---------|---------|---------|
| Orchestrator | 2 cores | 4GB RAM | 20GB SSD | 1Gbps |
| Workers | 4 cores | 8GB RAM | 50GB SSD | 1Gbps |
| Database | 4 cores | 8GB RAM | 100GB SSD | 1Gbps |
| Message Queue | 2 cores | 4GB RAM | 20GB SSD | 1Gbps |
| Web App | 1 core | 2GB RAM | 10GB SSD | 1Gbps |

#### Recommended System Requirements

| Component | CPU | Memory | Storage | Network |
|-----------|-----|---------|---------|---------|
| Orchestrator | 4 cores | 8GB RAM | 50GB SSD | 10Gbps |
| Workers | 8 cores | 16GB RAM | 200GB SSD | 10Gbps |
| Database | 8 cores | 32GB RAM | 500GB NVMe | 10Gbps |
| Message Queue | 4 cores | 8GB RAM | 100GB SSD | 10Gbps |
| Web App | 2 cores | 4GB RAM | 20GB SSD | 10Gbps |

### Docker Compose Production

Create a production-ready `docker-compose.prod.yml`:

```yaml
version: '3.8'

services:
  postgres:
    image: postgres:15
    environment:
      POSTGRES_DB: sentinel
      POSTGRES_USER: sentinel
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    volumes:
      - postgres_data:/var/lib/postgresql/data
      - ./db/init.sql:/docker-entrypoint-initdb.d/init.sql
    ports:
      - "5432:5432"
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U sentinel"]
      interval: 30s
      timeout: 10s
      retries: 3

  rabbitmq:
    image: rabbitmq:3-management
    environment:
      RABBITMQ_DEFAULT_USER: sentinel
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASSWORD}
    volumes:
      - rabbitmq_data:/var/lib/rabbitmq
    ports:
      - "5672:5672"
      - "15672:15672"
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "check_port_connectivity"]
      interval: 30s
      timeout: 10s
      retries: 3

  orchestrator:
    build:
      context: ./orchestrator
      dockerfile: Dockerfile.prod
    environment:
      NODE_ENV: production
      DATABASE_URL: postgresql://sentinel:${DB_PASSWORD}@postgres:5432/sentinel
      RABBITMQ_URL: amqp://sentinel:${RABBITMQ_PASSWORD}@rabbitmq:5672
      JWT_SECRET: ${JWT_SECRET}
      API_PORT: 3000
    ports:
      - "3000:3000"
    depends_on:
      postgres:
        condition: service_healthy
      rabbitmq:
        condition: service_healthy
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:3000/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  worker:
    build:
      context: ./workers
      dockerfile: Dockerfile.prod
    environment:
      RABBITMQ_URL: amqp://sentinel:${RABBITMQ_PASSWORD}@rabbitmq:5672
      DATABASE_URL: postgresql://sentinel:${DB_PASSWORD}@postgres:5432/sentinel
      WORKER_CONCURRENCY: 4
    depends_on:
      postgres:
        condition: service_healthy
      rabbitmq:
        condition: service_healthy
    restart: unless-stopped
    deploy:
      replicas: 3

  webapp:
    build:
      context: ./webapp
      dockerfile: Dockerfile.prod
    environment:
      REACT_APP_API_URL: https://api.sentinel.company.com
      REACT_APP_ENV: production
    ports:
      - "8080:80"
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:80"]
      interval: 30s
      timeout: 10s
      retries: 3

  nginx:
    image: nginx:alpine
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/nginx.conf
      - ./nginx/ssl:/etc/nginx/ssl
    ports:
      - "80:80"
      - "443:443"
    depends_on:
      - orchestrator
      - webapp
    restart: unless-stopped

volumes:
  postgres_data:
  rabbitmq_data:
```

### Environment Variables

Create `.env.prod` file:

```env
# Database
DB_PASSWORD=your-secure-db-password

# Message Queue
RABBITMQ_PASSWORD=your-secure-rabbitmq-password

# Security
JWT_SECRET=your-very-long-jwt-secret-key
API_KEY_SECRET=your-api-key-secret

# SSL/TLS
SSL_CERT_PATH=/etc/nginx/ssl/cert.pem
SSL_KEY_PATH=/etc/nginx/ssl/key.pem

# Monitoring
ENABLE_METRICS=true
ENABLE_LOGGING=true
LOG_LEVEL=info

# External Services
SLACK_WEBHOOK_URL=https://hooks.slack.com/your-webhook
EMAIL_SMTP_HOST=smtp.company.com
EMAIL_SMTP_PORT=587
EMAIL_SMTP_USER=alerts@company.com
EMAIL_SMTP_PASSWORD=your-smtp-password
```

### Nginx Configuration

Create `nginx/nginx.conf`:

```nginx
events {
    worker_connections 1024;
}

http {
    upstream api {
        server orchestrator:3000;
    }

    upstream webapp {
        server webapp:80;
    }

    # Redirect HTTP to HTTPS
    server {
        listen 80;
        server_name sentinel.company.com;
        return 301 https://$server_name$request_uri;
    }

    # Main application
    server {
        listen 443 ssl http2;
        server_name sentinel.company.com;

        ssl_certificate /etc/nginx/ssl/cert.pem;
        ssl_certificate_key /etc/nginx/ssl/key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers HIGH:!aNULL:!MD5;

        # Security headers
        add_header X-Frame-Options DENY;
        add_header X-Content-Type-Options nosniff;
        add_header X-XSS-Protection "1; mode=block";
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains";

        # API routes
        location /api/ {
            proxy_pass http://api/;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }

        # Web application
        location / {
            proxy_pass http://webapp/;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }

        # Health check
        location /health {
            access_log off;
            return 200 "healthy\n";
            add_header Content-Type text/plain;
        }
    }
}
```

### Kubernetes Deployment

#### Namespace

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: sentinel-ai
```

#### PostgreSQL

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: postgres
  namespace: sentinel-ai
spec:
  serviceName: postgres
  replicas: 1
  selector:
    matchLabels:
      app: postgres
  template:
    metadata:
      labels:
        app: postgres
    spec:
      containers:
      - name: postgres
        image: postgres:15
        env:
        - name: POSTGRES_DB
          value: sentinel
        - name: POSTGRES_USER
          value: sentinel
        - name: POSTGRES_PASSWORD
          valueFrom:
            secretKeyRef:
              name: postgres-secret
              key: password
        ports:
        - containerPort: 5432
        volumeMounts:
        - name: postgres-storage
          mountPath: /var/lib/postgresql/data
  volumeClaimTemplates:
  - metadata:
      name: postgres-storage
    spec:
      accessModes: [ "ReadWriteOnce" ]
      resources:
        requests:
          storage: 100Gi
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
  namespace: sentinel-ai
spec:
  selector:
    app: postgres
  ports:
  - port: 5432
    targetPort: 5432
```

#### RabbitMQ

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: rabbitmq
  namespace: sentinel-ai
spec:
  serviceName: rabbitmq
  replicas: 1
  selector:
    matchLabels:
      app: rabbitmq
  template:
    metadata:
      labels:
        app: rabbitmq
    spec:
      containers:
      - name: rabbitmq
        image: rabbitmq:3-management
        env:
        - name: RABBITMQ_DEFAULT_USER
          value: sentinel
        - name: RABBITMQ_DEFAULT_PASS
          valueFrom:
            secretKeyRef:
              name: rabbitmq-secret
              key: password
        ports:
        - containerPort: 5672
        - containerPort: 15672
        volumeMounts:
        - name: rabbitmq-storage
          mountPath: /var/lib/rabbitmq
  volumeClaimTemplates:
  - metadata:
      name: rabbitmq-storage
    spec:
      accessModes: [ "ReadWriteOnce" ]
      resources:
        requests:
          storage: 20Gi
---
apiVersion: v1
kind: Service
metadata:
  name: rabbitmq
  namespace: sentinel-ai
spec:
  selector:
    app: rabbitmq
  ports:
  - name: amqp
    port: 5672
    targetPort: 5672
  - name: management
    port: 15672
    targetPort: 15672
```

#### Orchestrator

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orchestrator
  namespace: sentinel-ai
spec:
  replicas: 3
  selector:
    matchLabels:
      app: orchestrator
  template:
    metadata:
      labels:
        app: orchestrator
    spec:
      containers:
      - name: orchestrator
        image: sentinel-ai/orchestrator:latest
        env:
        - name: NODE_ENV
          value: production
        - name: DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: db-config
              key: url
        - name: RABBITMQ_URL
          valueFrom:
            secretKeyRef:
              name: rabbitmq-config
              key: url
        ports:
        - containerPort: 3000
        resources:
          requests:
            memory: "2Gi"
            cpu: "1000m"
          limits:
            memory: "4Gi"
            cpu: "2000m"
        readinessProbe:
          httpGet:
            path: /health
            port: 3000
          initialDelaySeconds: 30
          periodSeconds: 10
        livenessProbe:
          httpGet:
            path: /health
            port: 3000
          initialDelaySeconds: 60
          periodSeconds: 30
---
apiVersion: v1
kind: Service
metadata:
  name: orchestrator
  namespace: sentinel-ai
spec:
  selector:
    app: orchestrator
  ports:
  - port: 3000
    targetPort: 3000
```

#### Workers

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: sentinel-ai
spec:
  replicas: 5
  selector:
    matchLabels:
      app: worker
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
      - name: worker
        image: sentinel-ai/worker:latest
        env:
        - name: RABBITMQ_URL
          valueFrom:
            secretKeyRef:
              name: rabbitmq-config
              key: url
        - name: DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: db-config
              key: url
        - name: WORKER_CONCURRENCY
          value: "4"
        resources:
          requests:
            memory: "4Gi"
            cpu: "2000m"
          limits:
            memory: "8Gi"
            cpu: "4000m"
```

### SSL/TLS Configuration

#### Generate SSL Certificate

```bash
# Generate private key
openssl genrsa -out key.pem 4096

# Generate certificate signing request
openssl req -new -key key.pem -out csr.pem

# Generate self-signed certificate (for testing)
openssl x509 -req -days 365 -in csr.pem -signkey key.pem -out cert.pem

# Or use Let's Encrypt for production
certbot certonly --webroot -w /var/www/html -d sentinel.company.com
```

### Monitoring Setup

#### Prometheus Configuration

```yaml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: 'sentinel-orchestrator'
    static_configs:
      - targets: ['orchestrator:3000']
    metrics_path: '/metrics'

  - job_name: 'sentinel-workers'
    static_configs:
      - targets: ['worker:8080']
    metrics_path: '/metrics'

  - job_name: 'postgres'
    static_configs:
      - targets: ['postgres:5432']

  - job_name: 'rabbitmq'
    static_configs:
      - targets: ['rabbitmq:15692']
```

#### Grafana Dashboard

Import dashboard configuration from `monitoring/grafana-dashboard.json`.

### Backup Strategy

#### Database Backup Script

```bash
#!/bin/bash

# Database backup script
BACKUP_DIR="/backups/postgres"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="sentinel_backup_${TIMESTAMP}.sql"

# Create backup
docker exec postgres pg_dump -U sentinel sentinel > "${BACKUP_DIR}/${BACKUP_FILE}"

# Compress backup
gzip "${BACKUP_DIR}/${BACKUP_FILE}"

# Clean old backups (keep 30 days)
find "${BACKUP_DIR}" -name "*.gz" -mtime +30 -delete

# Upload to S3 (optional)
aws s3 cp "${BACKUP_DIR}/${BACKUP_FILE}.gz" s3://sentinel-backups/
```

#### Evidence Backup

```bash
#!/bin/bash

# Evidence backup script
EVIDENCE_DIR="/app/evidence"
BACKUP_DIR="/backups/evidence"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Create compressed archive
tar -czf "${BACKUP_DIR}/evidence_${TIMESTAMP}.tar.gz" -C "${EVIDENCE_DIR}" .

# Upload to S3
aws s3 cp "${BACKUP_DIR}/evidence_${TIMESTAMP}.tar.gz" s3://sentinel-evidence-backups/

# Clean local backups (keep 7 days)
find "${BACKUP_DIR}" -name "*.tar.gz" -mtime +7 -delete
```

### Security Hardening

#### 1. Container Security

```dockerfile
# Use non-root user
FROM node:18-alpine
RUN addgroup -g 1001 -S nodejs
RUN adduser -S sentinel -u 1001
USER sentinel

# Remove unnecessary packages
RUN apk del --purge wget curl
```

#### 2. Network Security

```yaml
# Docker Compose network isolation
networks:
  frontend:
    driver: bridge
  backend:
    driver: bridge
    internal: true

services:
  orchestrator:
    networks:
      - frontend
      - backend
  
  postgres:
    networks:
      - backend
```

#### 3. Secret Management

```bash
# Use Docker Secrets
echo "your-db-password" | docker secret create db_password -
echo "your-jwt-secret" | docker secret create jwt_secret -
```

### Performance Tuning

#### PostgreSQL Optimization

```sql
-- postgresql.conf optimizations
shared_buffers = 256MB
effective_cache_size = 1GB
maintenance_work_mem = 64MB
checkpoint_completion_target = 0.9
wal_buffers = 16MB
default_statistics_target = 100
random_page_cost = 1.1
effective_io_concurrency = 200
work_mem = 4MB
min_wal_size = 1GB
max_wal_size = 4GB
```

#### Application Optimization

```javascript
// Node.js performance settings
process.env.UV_THREADPOOL_SIZE = 128;
process.env.NODE_OPTIONS = '--max-old-space-size=4096';
```

### Troubleshooting

#### Common Issues

1. **Database Connection Errors**
   ```bash
   # Check database connectivity
   docker exec -it postgres psql -U sentinel -d sentinel
   
   # Check logs
   docker logs postgres
   ```

2. **Worker Not Processing Tasks**
   ```bash
   # Check RabbitMQ queue
   docker exec -it rabbitmq rabbitmqctl list_queues
   
   # Check worker logs
   docker logs worker
   ```

3. **High Memory Usage**
   ```bash
   # Monitor container resources
   docker stats
   
   # Check application metrics
   curl http://localhost:3000/metrics
   ```

#### Log Analysis

```bash
# Centralized logging with ELK stack
docker run -d --name elasticsearch elasticsearch:7.17.0
docker run -d --name kibana --link elasticsearch:elasticsearch kibana:7.17.0
docker run -d --name logstash logstash:7.17.0
```

### Scaling

#### Horizontal Scaling

1. **Add Worker Replicas**
   ```bash
   docker-compose up --scale worker=5
   ```

2. **Load Balancer Configuration**
   ```nginx
   upstream orchestrator {
       server orchestrator1:3000;
       server orchestrator2:3000;
       server orchestrator3:3000;
   }
   ```

#### Vertical Scaling

1. **Increase Resource Limits**
   ```yaml
   resources:
     limits:
       memory: "8Gi"
       cpu: "4000m"
   ```

### Maintenance

#### Update Procedure

1. **Backup Data**
2. **Stop Services**
3. **Update Images**
4. **Run Migrations**
5. **Start Services**
6. **Verify Health**

```bash
# Update script
#!/bin/bash
./backup.sh
docker-compose down
docker-compose pull
docker-compose up -d
./test-integration.sh
```

This deployment guide provides comprehensive instructions for running Sentinel.AI in production environments with proper security, monitoring, and scalability considerations.