# Plugins Module

Extensible plugin system for Sentinel.AI that allows integration of custom scanners, security tools, and external integrations.

## 🎯 Overview

The Plugins module provides a flexible architecture for extending Sentinel.AI with custom security scanners, integrations, and analysis tools without modifying the core platform.

## 🧩 Plugin Types

### 🌐 Web Scanners
- **Nuclei Scanner** - Fast vulnerability scanner with community templates
- **OWASP ZAP** - Comprehensive web application security testing
- **SSL Scanner** - SSL/TLS configuration and certificate analysis
- **Security Headers** - HTTP security headers validation
- **Custom Web Tools** - Your own web security scanners

### 🔍 Network Scanners  
- **Nmap Scanner** - Network discovery and port scanning
- **Banner Grabbing** - Service identification and fingerprinting
- **Network Topology** - Infrastructure mapping
- **Custom Network Tools** - Your own network scanners

### 💻 Code Scanners
- **Semgrep SAST** - Static analysis with community rules
- **Dependency Scanner** - Vulnerable dependency detection
- **License Scanner** - Open source license compliance
- **Custom SAST Tools** - Your own code analysis tools

### ☁️ Cloud Scanners
- **AWS Security** - AWS security posture assessment
- **Azure Security** - Azure resource configuration analysis
- **GCP Security** - Google Cloud security scanning
- **Multi-Cloud** - Cross-cloud security assessment

### 📊 Log Analyzers
- **Anomaly Detection** - Machine learning-based log analysis
- **SIEM Integration** - Connect with existing SIEM systems
- **Behavioral Analysis** - User and system behavior patterns
- **Custom Analytics** - Your own log analysis tools

### 🔗 Integrations
- **Slack Notifications** - Send findings to Slack channels
- **JIRA Integration** - Create tickets for findings
- **Email Reports** - Automated email reporting
- **Custom Integrations** - Your own notification systems

## 🚀 Quick Start

### Installation
```bash
cd plugins/
pip install -r requirements.txt
```

### Using Built-in Plugins
```python
from plugins.plugin_system import create_plugin_manager

# Initialize plugin manager
manager = create_plugin_manager()

# List available plugins
print(manager.registry.list_plugins())

# Execute single scan
result = manager.execute_scan("nuclei_scanner", "https://example.com")

# Execute multiple scans
results = manager.execute_multi_scan("https://example.com", {
    "nuclei_scanner": {"templates": "cves"},
    "zap_scanner": {"scan_type": "active"},
    "ssl_scanner": {"check_certificate": True}
})

# Get recommendations for target type
recommended = manager.get_recommended_plugins("web")
```

### Plugin Configuration
```python
# Custom configuration for plugin
config = {
    "timeout": 30,
    "severity": "high,critical",
    "templates": "owasp,cves"
}

result = manager.execute_scan("nuclei_scanner", "https://target.com", config)
```

## 🛠️ Creating Custom Plugins

### Basic Plugin Structure
```python
from plugins.plugin_system import WebScannerPlugin, PluginMetadata, PluginType, ScanResult, ScanStatus

class MyCustomPlugin(WebScannerPlugin):
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="My Custom Scanner",
            version="1.0.0",
            description="Custom security scanner for specific needs",
            author="Your Company",
            plugin_type=PluginType.WEB_SCANNER,
            supported_targets=["web"],
            dependencies=["requests"],
            config_schema={
                "timeout": {"type": "integer", "default": 10},
                "depth": {"type": "integer", "default": 2}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        # Validate configuration parameters
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        # Implement your scanning logic
        return ScanResult(
            plugin_name="my_custom_plugin",
            target=target,
            status=ScanStatus.COMPLETED,
            findings=[],  # Your findings here
            metadata={},
            execution_time=0.0
        )
```

### Plugin Registration
```python
# Register your plugin
from plugins.plugin_system import PluginRegistry

registry = PluginRegistry()
registry.register_plugin("my_custom_plugin", MyCustomPlugin)
```

### Complete Example
See `example_custom_plugin.py` for a full implementation of a custom security headers scanner.

## 📋 Plugin Interface

### Required Methods
- **`metadata`** - Plugin information and configuration schema
- **`validate_config()`** - Validate plugin configuration
- **`scan()`** - Execute scan and return results

### Optional Methods
- **`health_check()`** - Check plugin readiness
- **`get_default_config()`** - Return default configuration

### Configuration Schema
```python
config_schema = {
    "parameter_name": {
        "type": "string|integer|boolean|array",
        "default": "default_value",
        "required": True,  # Optional
        "description": "Parameter description"
    }
}
```

## 🔧 Built-in Plugins

### Nuclei Scanner
```python
config = {
    "templates": "cves,owasp,tech-detect",
    "severity": "medium,high,critical",
    "timeout": 30,
    "rate_limit": 150
}
```

### OWASP ZAP
```python
config = {
    "scan_type": "active",  # passive, active, full
    "spider": True,
    "ajax_spider": False,
    "timeout": 300
}
```

### Nmap Scanner
```python
config = {
    "scan_type": "syn",     # syn, connect, udp
    "ports": "1-1000",
    "scripts": ["default", "vuln"],
    "timing": 4
}
```

### Semgrep SAST
```python
config = {
    "ruleset": "auto",      # auto, security, performance
    "language": "auto",     # auto, python, javascript, etc.
    "exclude": ["tests/", "node_modules/"],
    "severity": "ERROR"
}
```

### AWS Security
```python
config = {
    "services": ["s3", "ec2", "iam", "cloudtrail"],
    "regions": ["us-east-1", "us-west-2"],
    "profile": "default",
    "checks": ["public-access", "encryption", "logging"]
}
```

## 🎨 Plugin Development Best Practices

### Error Handling
```python
def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
    start_time = time.time()
    try:
        # Your scanning logic here
        findings = self._perform_scan(target, config)
        
        return ScanResult(
            plugin_name=self.metadata.name.lower(),
            target=target,
            status=ScanStatus.COMPLETED,
            findings=findings,
            metadata={"scan_config": config},
            execution_time=time.time() - start_time
        )
    except Exception as e:
        return ScanResult(
            plugin_name=self.metadata.name.lower(),
            target=target,
            status=ScanStatus.FAILED,
            findings=[],
            metadata={},
            execution_time=time.time() - start_time,
            error_message=str(e)
        )
```

### Logging
```python
import logging

class MyPlugin(PluginInterface):
    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        self.logger = logging.getLogger(f"plugin.{self.__class__.__name__}")
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        self.logger.info(f"Starting scan of {target}")
        # Scan logic
        self.logger.info(f"Scan completed with {len(findings)} findings")
```

### Configuration Validation
```python
def validate_config(self, config: Dict[str, Any]) -> bool:
    """Comprehensive configuration validation."""
    # Check required parameters
    required_params = ["api_key", "endpoint"]
    for param in required_params:
        if param not in config:
            self.logger.error(f"Required parameter missing: {param}")
            return False
    
    # Validate parameter types and ranges
    timeout = config.get("timeout", 30)
    if not isinstance(timeout, int) or timeout < 1 or timeout > 300:
        self.logger.error(f"Invalid timeout value: {timeout}")
        return False
    
    return True
```

### Finding Structure
```python
finding = {
    "title": "Vulnerability Title",
    "description": "Detailed description of the finding",
    "risk_level": "critical|high|medium|low",
    "category": "Category (e.g., Web Application, Network)",
    "cwe_id": "CWE-XXX",
    "cve_id": "CVE-YYYY-XXXX",  # If applicable
    "cvss_score": 7.5,          # If available
    "location": "Specific location (URL, file, etc.)",
    "evidence": "Proof or evidence of the vulnerability",
    "recommendation": "How to fix the issue",
    "references": ["URL1", "URL2"]  # Additional references
}
```

## 🔄 Integration with Core Platform

### Worker Integration
```python
# In workers/worker.py
from plugins.plugin_system import create_plugin_manager

class SentinelWorker:
    def __init__(self):
        self.plugin_manager = create_plugin_manager()
    
    def execute_scan(self, task):
        scanner_type = task.get("scanner_type", "web")
        target = task["target"]
        config = task.get("config", {})
        
        # Get recommended plugins for scanner type
        plugins = self.plugin_manager.get_recommended_plugins(scanner_type)
        
        # Execute scans
        results = {}
        for plugin_name in plugins:
            results[plugin_name] = self.plugin_manager.execute_scan(
                plugin_name, target, config.get(plugin_name, {})
            )
        
        return results
```

### REST API Integration
```python
# In orchestrator API
@app.post("/scan/custom")
async def custom_scan(request: CustomScanRequest):
    manager = create_plugin_manager()
    
    # Validate plugin exists
    if request.plugin_name not in manager.registry.list_plugins():
        raise HTTPException(404, "Plugin not found")
    
    # Execute scan
    result = manager.execute_scan(
        request.plugin_name,
        request.target,
        request.config
    )
    
    return result
```

## 📦 Plugin Distribution

### Plugin Package Structure
```
my_custom_plugin/
├── __init__.py
├── scanner.py          # Main plugin implementation
├── requirements.txt    # Plugin dependencies
├── config.yaml        # Default configuration
├── README.md          # Plugin documentation
└── tests/             # Plugin tests
    └── test_scanner.py
```

### Plugin Metadata File
```yaml
# plugin.yaml
name: "My Custom Scanner"
version: "1.0.0"
description: "Custom security scanner"
author: "Your Company"
plugin_type: "web_scanner"
supported_targets: ["web"]
dependencies:
  - "requests>=2.28.0"
  - "beautifulsoup4>=4.11.0"
entry_point: "scanner:MyCustomPlugin"
```

## 🧪 Testing Plugins

### Unit Testing
```python
import unittest
from plugins.plugin_system import PluginRegistry
from my_plugin import MyCustomPlugin

class TestMyPlugin(unittest.TestCase):
    def setUp(self):
        self.plugin = MyCustomPlugin()
    
    def test_metadata(self):
        metadata = self.plugin.metadata
        self.assertEqual(metadata.name, "My Custom Scanner")
        self.assertEqual(metadata.plugin_type, PluginType.WEB_SCANNER)
    
    def test_config_validation(self):
        valid_config = {"timeout": 30, "depth": 2}
        self.assertTrue(self.plugin.validate_config(valid_config))
        
        invalid_config = {"timeout": -1}
        self.assertFalse(self.plugin.validate_config(invalid_config))
    
    def test_scan_execution(self):
        result = self.plugin.scan("https://example.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertIsInstance(result.findings, list)
```

### Integration Testing
```python
def test_plugin_integration():
    manager = create_plugin_manager()
    
    # Test plugin discovery
    plugins = manager.registry.list_plugins()
    assert "my_custom_plugin" in plugins
    
    # Test scan execution
    result = manager.execute_scan("my_custom_plugin", "https://example.com")
    assert result.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]
```

## 🔧 Advanced Features

### Async Plugin Support
```python
import asyncio
from typing import Awaitable

class AsyncWebScannerPlugin(WebScannerPlugin):
    async def scan_async(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Async scan implementation."""
        # Async scanning logic
        pass
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Sync wrapper for async scan."""
        return asyncio.run(self.scan_async(target, config))
```

### Plugin Chaining
```python
class PluginChain:
    def __init__(self, plugins: List[str]):
        self.plugins = plugins
        self.manager = create_plugin_manager()
    
    def execute_chain(self, target: str) -> Dict[str, ScanResult]:
        results = {}
        
        for plugin_name in self.plugins:
            # Use previous results to inform next scan
            context = self._build_context(results)
            config = self._adapt_config(plugin_name, context)
            
            results[plugin_name] = self.manager.execute_scan(
                plugin_name, target, config
            )
        
        return results
```

### Plugin Marketplace Integration
```python
class PluginMarketplace:
    def __init__(self, registry_url: str):
        self.registry_url = registry_url
    
    def search_plugins(self, query: str) -> List[Dict[str, Any]]:
        """Search for plugins in marketplace."""
        pass
    
    def install_plugin(self, plugin_id: str, version: str = "latest"):
        """Install plugin from marketplace."""
        pass
    
    def update_plugin(self, plugin_name: str):
        """Update plugin to latest version."""
        pass
```

## 🚨 Security Considerations

### Plugin Isolation
- Run plugins in isolated environments
- Validate plugin code before execution
- Limit plugin system access
- Monitor plugin resource usage

### Configuration Security
- Encrypt sensitive configuration data
- Validate all input parameters
- Use secure defaults
- Implement configuration versioning

### Dependency Management
- Pin dependency versions
- Scan dependencies for vulnerabilities
- Use virtual environments
- Regular dependency updates

## 📚 Additional Resources

- **Plugin Development Guide**: See `docs/plugin_development.md`
- **API Reference**: Complete plugin interface documentation
- **Example Plugins**: Multiple working examples in `examples/`
- **Community Plugins**: Third-party plugin repository