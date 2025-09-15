"""
Example Custom Plugin for Sentinel.AI

This demonstrates how to create a custom scanner plugin
that integrates with the Sentinel.AI plugin system.
"""

import time
import requests
from typing import Dict, List, Any
from plugins.plugin_system import WebScannerPlugin, PluginMetadata, PluginType, ScanResult, ScanStatus


class CustomSecurityHeadersPlugin(WebScannerPlugin):
    """
    Custom plugin to check HTTP security headers.
    
    This plugin demonstrates how to create a custom scanner
    that checks for security-related HTTP headers on web applications.
    """
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Security Headers Scanner",
            version="1.0.0",
            description="Comprehensive HTTP security headers analysis",
            author="Your Company",
            plugin_type=PluginType.WEB_SCANNER,
            supported_targets=["web"],
            dependencies=["requests"],
            config_schema={
                "timeout": {"type": "integer", "default": 10},
                "follow_redirects": {"type": "boolean", "default": True},
                "check_subdomains": {"type": "boolean", "default": False},
                "user_agent": {"type": "string", "default": "Sentinel.AI Security Scanner"}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """Validate plugin configuration."""
        timeout = config.get("timeout", 10)
        if not isinstance(timeout, int) or timeout < 1 or timeout > 300:
            return False
        
        return True
    
    def health_check(self) -> bool:
        """Check if plugin dependencies are available."""
        try:
            import requests
            return True
        except ImportError:
            self.logger.error("requests library not available")
            return False
    
    def get_default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {
            "timeout": 10,
            "follow_redirects": True,
            "check_subdomains": False,
            "user_agent": "Sentinel.AI Security Scanner"
        }
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Execute scan against target."""
        return self.scan_web_app(target, config or {})
    
    def scan_web_app(self, url: str, config: Dict[str, Any]) -> ScanResult:
        """Scan web application for security headers."""
        start_time = time.time()
        findings = []
        
        try:
            # Merge with default config
            scan_config = {**self.get_default_config(), **(config or {})}
            
            # Make HTTP request
            headers = {"User-Agent": scan_config["user_agent"]}
            response = requests.get(
                url,
                headers=headers,
                timeout=scan_config["timeout"],
                allow_redirects=scan_config["follow_redirects"],
                verify=True
            )
            
            # Check security headers
            findings.extend(self._check_security_headers(url, response.headers))
            
            # Check additional security aspects
            findings.extend(self._check_response_security(url, response))
            
            execution_time = time.time() - start_time
            
            return ScanResult(
                plugin_name="custom_security_headers",
                target=url,
                status=ScanStatus.COMPLETED,
                findings=findings,
                metadata={
                    "response_code": response.status_code,
                    "content_type": response.headers.get("content-type", "unknown"),
                    "server": response.headers.get("server", "unknown"),
                    "scan_config": scan_config
                },
                execution_time=execution_time
            )
            
        except requests.RequestException as e:
            execution_time = time.time() - start_time
            return ScanResult(
                plugin_name="custom_security_headers",
                target=url,
                status=ScanStatus.FAILED,
                findings=[],
                metadata={},
                execution_time=execution_time,
                error_message=f"Request failed: {str(e)}"
            )
        except Exception as e:
            execution_time = time.time() - start_time
            return ScanResult(
                plugin_name="custom_security_headers",
                target=url,
                status=ScanStatus.FAILED,
                findings=[],
                metadata={},
                execution_time=execution_time,
                error_message=f"Scan failed: {str(e)}"
            )
    
    def _check_security_headers(self, url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
        """Check for security-related HTTP headers."""
        findings = []
        
        # Define security headers to check
        security_headers = {
            "strict-transport-security": {
                "name": "HTTP Strict Transport Security (HSTS)",
                "risk_level": "medium",
                "description": "HSTS header not present - communications may be vulnerable to downgrade attacks"
            },
            "content-security-policy": {
                "name": "Content Security Policy (CSP)",
                "risk_level": "medium", 
                "description": "CSP header not present - application may be vulnerable to XSS attacks"
            },
            "x-frame-options": {
                "name": "X-Frame-Options",
                "risk_level": "medium",
                "description": "X-Frame-Options header not present - application may be vulnerable to clickjacking"
            },
            "x-content-type-options": {
                "name": "X-Content-Type-Options",
                "risk_level": "low",
                "description": "X-Content-Type-Options header not present - may be vulnerable to MIME sniffing attacks"
            },
            "referrer-policy": {
                "name": "Referrer Policy",
                "risk_level": "low",
                "description": "Referrer-Policy header not present - referrer information may leak"
            },
            "permissions-policy": {
                "name": "Permissions Policy",
                "risk_level": "low",
                "description": "Permissions-Policy header not present - browser features not restricted"
            }
        }
        
        # Convert headers to lowercase for case-insensitive comparison
        lower_headers = {k.lower(): v for k, v in headers.items()}
        
        # Check for missing security headers
        for header, info in security_headers.items():
            if header not in lower_headers:
                findings.append({
                    "title": f"Missing {info['name']} Header",
                    "description": info["description"],
                    "risk_level": info["risk_level"],
                    "category": "HTTP Security Headers",
                    "location": url,
                    "evidence": f"Header '{header}' not found in response",
                    "recommendation": f"Add {header} header to improve security posture",
                    "cwe_id": "CWE-693",  # Protection Mechanism Failure
                    "references": [
                        "https://owasp.org/www-project-secure-headers/",
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"
                    ]
                })
        
        # Check for insecure header values
        findings.extend(self._check_header_values(url, lower_headers))
        
        return findings
    
    def _check_header_values(self, url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
        """Check for insecure values in security headers."""
        findings = []
        
        # Check X-Frame-Options values
        x_frame_options = headers.get("x-frame-options", "").lower()
        if x_frame_options and x_frame_options not in ["deny", "sameorigin"]:
            findings.append({
                "title": "Weak X-Frame-Options Configuration",
                "description": f"X-Frame-Options header has weak value: {x_frame_options}",
                "risk_level": "medium",
                "category": "HTTP Security Headers",
                "location": url,
                "evidence": f"X-Frame-Options: {headers.get('x-frame-options')}",
                "recommendation": "Set X-Frame-Options to 'DENY' or 'SAMEORIGIN'",
                "cwe_id": "CWE-1021"  # Improper Restriction of Rendered UI Layers
            })
        
        # Check for server information disclosure
        server = headers.get("server", "")
        if server and any(keyword in server.lower() for keyword in ["apache", "nginx", "iis", "tomcat"]):
            findings.append({
                "title": "Server Information Disclosure",
                "description": f"Server header reveals technology information: {server}",
                "risk_level": "low",
                "category": "Information Disclosure",
                "location": url,
                "evidence": f"Server: {server}",
                "recommendation": "Remove or obscure server version information",
                "cwe_id": "CWE-200"  # Information Exposure
            })
        
        # Check Content-Security-Policy for unsafe directives
        csp = headers.get("content-security-policy", "")
        if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
            findings.append({
                "title": "Unsafe Content Security Policy",
                "description": "CSP contains unsafe directives that reduce protection",
                "risk_level": "medium",
                "category": "HTTP Security Headers",
                "location": url,
                "evidence": f"CSP contains unsafe directives: {csp[:100]}...",
                "recommendation": "Remove 'unsafe-inline' and 'unsafe-eval' from CSP directives",
                "cwe_id": "CWE-79"  # Cross-site Scripting
            })
        
        return findings
    
    def _check_response_security(self, url: str, response) -> List[Dict[str, Any]]:
        """Check additional security aspects of the response."""
        findings = []
        
        # Check for HTTPS usage
        if not url.startswith("https://"):
            findings.append({
                "title": "Insecure HTTP Protocol",
                "description": "Application is accessible over unencrypted HTTP",
                "risk_level": "high",
                "category": "Transport Security",
                "location": url,
                "evidence": f"URL scheme: {url.split('://')[0]}",
                "recommendation": "Redirect all HTTP traffic to HTTPS and implement HSTS",
                "cwe_id": "CWE-319"  # Cleartext Transmission
            })
        
        # Check for error information disclosure
        if response.status_code >= 500:
            content_preview = response.text[:200] if hasattr(response, 'text') else ""
            if any(keyword in content_preview.lower() for keyword in 
                   ["stack trace", "exception", "error", "debug", "sql"]):
                findings.append({
                    "title": "Error Information Disclosure",
                    "description": f"Server error response may contain sensitive information",
                    "risk_level": "medium",
                    "category": "Information Disclosure",
                    "location": url,
                    "evidence": f"HTTP {response.status_code} response contains error details",
                    "recommendation": "Configure custom error pages that don't expose system information",
                    "cwe_id": "CWE-209"  # Information Exposure Through Error Messages
                })
        
        return findings


# Additional example: Integration plugin
class SlackNotificationPlugin(PluginInterface):
    """Plugin to send security findings to Slack."""
    
    @property
    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="Slack Notifications",
            version="1.0.0",
            description="Send security findings to Slack channels",
            author="Your Company",
            plugin_type=PluginType.INTEGRATION,
            supported_targets=["notification"],
            dependencies=["requests"],
            config_schema={
                "webhook_url": {"type": "string", "required": True},
                "channel": {"type": "string", "default": "#security"},
                "severity_filter": {"type": "string", "default": "high,critical"}
            }
        )
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """Validate Slack configuration."""
        webhook_url = config.get("webhook_url")
        if not webhook_url or not webhook_url.startswith("https://hooks.slack.com"):
            return False
        return True
    
    def scan(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Send notification - not a traditional scan."""
        # This would typically be called by the orchestrator
        # to send findings to Slack after other scans complete
        return ScanResult(
            plugin_name="slack_notification",
            target=target,
            status=ScanStatus.COMPLETED,
            findings=[],
            metadata={"notification_sent": True},
            execution_time=0.1
        )


# Registration example
if __name__ == "__main__":
    # Example of how to test the custom plugin
    from plugins.plugin_system import PluginRegistry
    
    # Create registry and register custom plugin
    registry = PluginRegistry()
    registry.register_plugin("security_headers", CustomSecurityHeadersPlugin)
    
    # Test the plugin
    plugin = registry.get_plugin("security_headers")
    result = plugin.scan("https://example.com")
    
    print(f"Scan completed with status: {result.status}")
    print(f"Found {len(result.findings)} findings")
    for finding in result.findings:
        print(f"- {finding['title']} ({finding['risk_level']})")