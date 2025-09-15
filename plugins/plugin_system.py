"""
Sentinel.AI Plugin System

Extensible plugin architecture for integrating custom scanners,
security tools, and external integrations into the Sentinel.AI platform.
"""

import os
import json
import logging
import importlib
import inspect
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Type
from pathlib import Path
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class PluginType(Enum):
    """Plugin types supported by Sentinel.AI."""
    WEB_SCANNER = "web_scanner"
    NETWORK_SCANNER = "network_scanner"
    CODE_SCANNER = "code_scanner"
    CLOUD_SCANNER = "cloud_scanner"
    LOG_ANALYZER = "log_analyzer"
    INTEGRATION = "integration"
    REPORT_FORMATTER = "report_formatter"


class ScanStatus(Enum):
    """Scan execution status."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"


@dataclass
class PluginMetadata:
    """Plugin metadata structure."""
    name: str
    version: str
    description: str
    author: str
    plugin_type: PluginType
    supported_targets: List[str]
    dependencies: List[str]
    config_schema: Dict[str, Any]
    output_format: str = "sarif"


@dataclass
class ScanResult:
    """Standardized scan result structure."""
    plugin_name: str
    target: str
    status: ScanStatus
    findings: List[Dict[str, Any]]
    metadata: Dict[str, Any]
    execution_time: float
    error_message: Optional[str] = None


class PluginInterface(ABC):
    """Abstract base class for all Sentinel.AI plugins."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.logger = logging.getLogger(f"plugin.{self.__class__.__name__}")
    
    @property
    @abstractmethod
    def metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        pass
    
    @abstractmethod
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """Validate plugin configuration."""
        pass
    
    @abstractmethod
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Execute scan against target."""
        pass
    
    def health_check(self) -> bool:
        """Check if plugin is healthy and ready to scan."""
        return True
    
    def get_default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {}


class WebScannerPlugin(PluginInterface):
    """Base class for web application scanners."""
    
    @abstractmethod
    def scan_web_app(self, url: str, config: Dict[str, Any]) -> ScanResult:
        """Scan web application."""
        pass


class NetworkScannerPlugin(PluginInterface):
    """Base class for network scanners."""
    
    @abstractmethod
    def scan_network(self, target: str, config: Dict[str, Any]) -> ScanResult:
        """Scan network target."""
        pass


class CodeScannerPlugin(PluginInterface):
    """Base class for code analysis scanners."""
    
    @abstractmethod
    def scan_code(self, path: str, config: Dict[str, Any]) -> ScanResult:
        """Scan code repository."""
        pass


class CloudScannerPlugin(PluginInterface):
    """Base class for cloud security scanners."""
    
    @abstractmethod
    def scan_cloud(self, credentials: Dict[str, Any], config: Dict[str, Any]) -> ScanResult:
        """Scan cloud infrastructure."""
        pass


class PluginRegistry:
    """Central registry for managing plugins."""
    
    def __init__(self, plugins_dir: str = "plugins"):
        self.plugins_dir = Path(plugins_dir)
        self.registered_plugins: Dict[str, Type[PluginInterface]] = {}
        self.plugin_instances: Dict[str, PluginInterface] = {}
        self.plugin_metadata: Dict[str, PluginMetadata] = {}
        
    def discover_plugins(self):
        """Discover and load plugins from plugins directory."""
        logger.info(f"Discovering plugins in {self.plugins_dir}")
        
        # Load built-in plugins
        self._load_builtin_plugins()
        
        # Load external plugins
        self._load_external_plugins()
        
        logger.info(f"Discovered {len(self.registered_plugins)} plugins")
    
    def _load_builtin_plugins(self):
        """Load built-in scanner plugins."""
        builtin_plugins = [
            ('nuclei_scanner', NucleiScannerPlugin),
            ('zap_scanner', ZAPScannerPlugin),
            ('nmap_scanner', NmapScannerPlugin),
            ('semgrep_scanner', SemgrepScannerPlugin),
            ('aws_scanner', AWSSecurityPlugin),
            ('dependency_scanner', DependencyScannerPlugin),
            ('ssl_scanner', SSLScannerPlugin),
            ('log_analyzer', LogAnalyzerPlugin)
        ]
        
        for name, plugin_class in builtin_plugins:
            try:
                self.register_plugin(name, plugin_class)
                logger.info(f"Loaded built-in plugin: {name}")
            except Exception as e:
                logger.warning(f"Failed to load built-in plugin {name}: {e}")
    
    def _load_external_plugins(self):
        """Load external plugins from directory."""
        if not self.plugins_dir.exists():
            logger.warning(f"Plugins directory not found: {self.plugins_dir}")
            return
        
        for plugin_file in self.plugins_dir.glob("*.py"):
            if plugin_file.name.startswith("__"):
                continue
                
            try:
                self._load_plugin_file(plugin_file)
            except Exception as e:
                logger.error(f"Failed to load plugin {plugin_file}: {e}")
    
    def _load_plugin_file(self, plugin_file: Path):
        """Load a single plugin file."""
        module_name = plugin_file.stem
        spec = importlib.util.spec_from_file_location(module_name, plugin_file)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        
        # Find plugin classes in module
        for name, obj in inspect.getmembers(module):
            if (inspect.isclass(obj) and 
                issubclass(obj, PluginInterface) and 
                obj != PluginInterface):
                
                plugin_name = name.lower().replace("plugin", "")
                self.register_plugin(plugin_name, obj)
                logger.info(f"Loaded external plugin: {plugin_name}")
    
    def register_plugin(self, name: str, plugin_class: Type[PluginInterface]):
        """Register a plugin class."""
        if not issubclass(plugin_class, PluginInterface):
            raise ValueError(f"Plugin {name} must inherit from PluginInterface")
        
        self.registered_plugins[name] = plugin_class
        
        # Create instance to get metadata
        try:
            instance = plugin_class()
            self.plugin_metadata[name] = instance.metadata
            logger.debug(f"Registered plugin {name} with metadata")
        except Exception as e:
            logger.warning(f"Could not load metadata for plugin {name}: {e}")
    
    def get_plugin(self, name: str, config: Dict[str, Any] = None) -> PluginInterface:
        """Get plugin instance by name."""
        if name not in self.registered_plugins:
            raise ValueError(f"Plugin {name} not found")
        
        # Return cached instance or create new one
        cache_key = f"{name}_{hash(json.dumps(config or {}, sort_keys=True))}"
        
        if cache_key not in self.plugin_instances:
            plugin_class = self.registered_plugins[name]
            self.plugin_instances[cache_key] = plugin_class(config)
        
        return self.plugin_instances[cache_key]
    
    def list_plugins(self, plugin_type: PluginType = None) -> List[str]:
        """List available plugins, optionally filtered by type."""
        if plugin_type is None:
            return list(self.registered_plugins.keys())
        
        return [
            name for name, metadata in self.plugin_metadata.items()
            if metadata.plugin_type == plugin_type
        ]
    
    def get_plugin_metadata(self, name: str) -> PluginMetadata:
        """Get metadata for a specific plugin."""
        if name not in self.plugin_metadata:
            raise ValueError(f"Plugin {name} not found")
        return self.plugin_metadata[name]


class PluginManager:
    """Manager for executing and coordinating plugin scans."""
    
    def __init__(self, registry: PluginRegistry = None):
        self.registry = registry or PluginRegistry()
        self.registry.discover_plugins()
        
    def execute_scan(self, plugin_name: str, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Execute scan using specified plugin."""
        try:
            plugin = self.registry.get_plugin(plugin_name, config)
            
            # Validate configuration
            if not plugin.validate_config(config or {}):
                raise ValueError(f"Invalid configuration for plugin {plugin_name}")
            
            # Health check
            if not plugin.health_check():
                raise RuntimeError(f"Plugin {plugin_name} failed health check")
            
            # Execute scan
            logger.info(f"Executing scan with plugin {plugin_name} on target {target}")
            result = plugin.scan(target, config)
            
            logger.info(f"Scan completed: {result.status.value}")
            return result
            
        except Exception as e:
            logger.error(f"Scan failed with plugin {plugin_name}: {e}")
            return ScanResult(
                plugin_name=plugin_name,
                target=target,
                status=ScanStatus.FAILED,
                findings=[],
                metadata={},
                execution_time=0.0,
                error_message=str(e)
            )
    
    def execute_multi_scan(self, target: str, plugin_configs: Dict[str, Dict[str, Any]]) -> Dict[str, ScanResult]:
        """Execute multiple scans with different plugins."""
        results = {}
        
        for plugin_name, config in plugin_configs.items():
            try:
                results[plugin_name] = self.execute_scan(plugin_name, target, config)
            except Exception as e:
                logger.error(f"Multi-scan failed for plugin {plugin_name}: {e}")
                results[plugin_name] = ScanResult(
                    plugin_name=plugin_name,
                    target=target,
                    status=ScanStatus.FAILED,
                    findings=[],
                    metadata={},
                    execution_time=0.0,
                    error_message=str(e)
                )
        
        return results
    
    def get_recommended_plugins(self, target_type: str) -> List[str]:
        """Get recommended plugins for target type."""
        recommendations = {
            "web": ["nuclei_scanner", "zap_scanner", "ssl_scanner"],
            "network": ["nmap_scanner"],
            "code": ["semgrep_scanner", "dependency_scanner"],
            "cloud_aws": ["aws_scanner"],
            "logs": ["log_analyzer"]
        }
        
        return recommendations.get(target_type, [])


# Built-in Plugin Implementations

class NucleiScannerPlugin(WebScannerPlugin):
    """Nuclei vulnerability scanner plugin."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Nuclei Scanner",
            version="1.0.0",
            description="Fast vulnerability scanner using community templates",
            author="Sentinel.AI",
            plugin_type=PluginType.WEB_SCANNER,
            supported_targets=["web", "network"],
            dependencies=["nuclei"],
            config_schema={
                "templates": {"type": "string", "default": "all"},
                "severity": {"type": "string", "default": "medium,high,critical"},
                "timeout": {"type": "integer", "default": 30}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True  # Basic validation
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_web_app(target, config or {})
    
    def scan_web_app(self, url: str, config: Dict[str, Any]) -> ScanResult:
        # Mock implementation - would run actual nuclei scanner
        import time
        time.sleep(2)  # Simulate scan time
        
        return ScanResult(
            plugin_name="nuclei_scanner",
            target=url,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Nuclei Template Match",
                    "description": "Detected potential vulnerability using nuclei templates",
                    "risk_level": "medium",
                    "category": "Web Application",
                    "cwe_id": "CWE-200",
                    "cvss_score": 5.3
                }
            ],
            metadata={"scanner": "nuclei", "templates_used": config.get("templates", "all")},
            execution_time=2.0
        )


class ZAPScannerPlugin(WebScannerPlugin):
    """OWASP ZAP scanner plugin."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="OWASP ZAP",
            version="1.0.0",
            description="OWASP ZAP web application security scanner",
            author="Sentinel.AI",
            plugin_type=PluginType.WEB_SCANNER,
            supported_targets=["web"],
            dependencies=["zaproxy"],
            config_schema={
                "scan_type": {"type": "string", "default": "active"},
                "spider": {"type": "boolean", "default": True},
                "ajax_spider": {"type": "boolean", "default": False}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_web_app(target, config or {})
    
    def scan_web_app(self, url: str, config: Dict[str, Any]) -> ScanResult:
        # Mock ZAP scan implementation
        import time
        time.sleep(3)
        
        return ScanResult(
            plugin_name="zap_scanner",
            target=url,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Cross-Site Scripting (XSS)",
                    "description": "Reflected XSS vulnerability detected",
                    "risk_level": "high",
                    "category": "Web Application",
                    "cwe_id": "CWE-79",
                    "cvss_score": 7.2
                }
            ],
            metadata={"scanner": "zap", "scan_type": config.get("scan_type", "active")},
            execution_time=3.0
        )


class NmapScannerPlugin(NetworkScannerPlugin):
    """Nmap network scanner plugin."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Nmap Scanner",
            version="1.0.0",
            description="Network discovery and port scanning with Nmap",
            author="Sentinel.AI",
            plugin_type=PluginType.NETWORK_SCANNER,
            supported_targets=["network", "host"],
            dependencies=["nmap"],
            config_schema={
                "scan_type": {"type": "string", "default": "syn"},
                "ports": {"type": "string", "default": "1-1000"},
                "scripts": {"type": "array", "default": ["default"]}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_network(target, config or {})
    
    def scan_network(self, target: str, config: Dict[str, Any]) -> ScanResult:
        # Mock nmap scan
        import time
        time.sleep(2)
        
        return ScanResult(
            plugin_name="nmap_scanner",
            target=target,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Open Port Detected",
                    "description": f"Port 22 (SSH) is open on {target}",
                    "risk_level": "low",
                    "category": "Network",
                    "location": f"{target}:22"
                }
            ],
            metadata={"scanner": "nmap", "ports_scanned": config.get("ports", "1-1000")},
            execution_time=2.0
        )


class SemgrepScannerPlugin(CodeScannerPlugin):
    """Semgrep static analysis plugin."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Semgrep SAST",
            version="1.0.0",
            description="Static analysis with Semgrep rules",
            author="Sentinel.AI",
            plugin_type=PluginType.CODE_SCANNER,
            supported_targets=["code"],
            dependencies=["semgrep"],
            config_schema={
                "ruleset": {"type": "string", "default": "auto"},
                "language": {"type": "string", "default": "auto"},
                "exclude": {"type": "array", "default": []}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_code(target, config or {})
    
    def scan_code(self, path: str, config: Dict[str, Any]) -> ScanResult:
        # Mock semgrep scan
        import time
        time.sleep(1.5)
        
        return ScanResult(
            plugin_name="semgrep_scanner",
            target=path,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "SQL Injection Risk",
                    "description": "Potential SQL injection in database query",
                    "risk_level": "high",
                    "category": "Code Quality",
                    "cwe_id": "CWE-89",
                    "location": f"{path}/src/db.py:45"
                }
            ],
            metadata={"scanner": "semgrep", "ruleset": config.get("ruleset", "auto")},
            execution_time=1.5
        )


class AWSSecurityPlugin(CloudScannerPlugin):
    """AWS security posture scanner."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="AWS Security Scanner",
            version="1.0.0",
            description="AWS cloud security posture assessment",
            author="Sentinel.AI",
            plugin_type=PluginType.CLOUD_SCANNER,
            supported_targets=["aws"],
            dependencies=["boto3"],
            config_schema={
                "services": {"type": "array", "default": ["s3", "ec2", "iam"]},
                "regions": {"type": "array", "default": ["us-east-1"]},
                "profile": {"type": "string", "default": "default"}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_cloud({"profile": config.get("profile", "default")}, config or {})
    
    def scan_cloud(self, credentials: Dict[str, Any], config: Dict[str, Any]) -> ScanResult:
        # Mock AWS scan
        import time
        time.sleep(2.5)
        
        return ScanResult(
            plugin_name="aws_scanner",
            target="aws_account",
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "S3 Bucket Public Read",
                    "description": "S3 bucket configured for public read access",
                    "risk_level": "high",
                    "category": "Cloud Security",
                    "location": "s3://example-bucket"
                }
            ],
            metadata={"scanner": "aws_security", "services": config.get("services", [])},
            execution_time=2.5
        )


class DependencyScannerPlugin(CodeScannerPlugin):
    """Dependency vulnerability scanner."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Dependency Scanner",
            version="1.0.0",
            description="Scan for vulnerable dependencies",
            author="Sentinel.AI",
            plugin_type=PluginType.CODE_SCANNER,
            supported_targets=["code"],
            dependencies=["safety", "npm-audit"],
            config_schema={
                "package_manager": {"type": "string", "default": "auto"},
                "severity": {"type": "string", "default": "high"}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_code(target, config or {})
    
    def scan_code(self, path: str, config: Dict[str, Any]) -> ScanResult:
        # Mock dependency scan
        import time
        time.sleep(1)
        
        return ScanResult(
            plugin_name="dependency_scanner",
            target=path,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Vulnerable Dependency",
                    "description": "lodash version 4.17.15 has known vulnerabilities",
                    "risk_level": "medium",
                    "category": "Dependencies",
                    "cve_id": "CVE-2020-8203"
                }
            ],
            metadata={"scanner": "dependency", "package_manager": "npm"},
            execution_time=1.0
        )


class SSLScannerPlugin(WebScannerPlugin):
    """SSL/TLS configuration scanner."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="SSL Scanner",
            version="1.0.0",
            description="SSL/TLS configuration and certificate analysis",
            author="Sentinel.AI",
            plugin_type=PluginType.WEB_SCANNER,
            supported_targets=["web"],
            dependencies=["sslyze"],
            config_schema={
                "check_certificate": {"type": "boolean", "default": True},
                "check_protocols": {"type": "boolean", "default": True},
                "check_ciphers": {"type": "boolean", "default": True}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        return self.scan_web_app(target, config or {})
    
    def scan_web_app(self, url: str, config: Dict[str, Any]) -> ScanResult:
        # Mock SSL scan
        import time
        time.sleep(1)
        
        return ScanResult(
            plugin_name="ssl_scanner",
            target=url,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Weak SSL Cipher",
                    "description": "Server supports weak cipher suites",
                    "risk_level": "medium",
                    "category": "SSL/TLS",
                    "location": url
                }
            ],
            metadata={"scanner": "ssl", "protocols_checked": ["TLS1.2", "TLS1.3"]},
            execution_time=1.0
        )


class LogAnalyzerPlugin(PluginInterface):
    """Log analysis and anomaly detection plugin."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Log Analyzer",
            version="1.0.0",
            description="Security log analysis and anomaly detection",
            author="Sentinel.AI",
            plugin_type=PluginType.LOG_ANALYZER,
            supported_targets=["logs"],
            dependencies=["pandas", "scikit-learn"],
            config_schema={
                "log_format": {"type": "string", "default": "auto"},
                "timeframe": {"type": "string", "default": "24h"},
                "anomaly_threshold": {"type": "float", "default": 0.95}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        # Mock log analysis
        import time
        time.sleep(2)
        
        return ScanResult(
            plugin_name="log_analyzer",
            target=target,
            status=ScanStatus.COMPLETED,
            findings=[
                {
                    "title": "Suspicious Login Pattern",
                    "description": "Unusual login attempts detected",
                    "risk_level": "medium",
                    "category": "Behavioral",
                    "location": target
                }
            ],
            metadata={"scanner": "log_analyzer", "timeframe": config.get("timeframe", "24h")},
            execution_time=2.0
        )


# Factory function for easy usage
def create_plugin_manager() -> PluginManager:
    """Factory function to create plugin manager instance."""
    return PluginManager()