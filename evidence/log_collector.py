"""
Log File Collector for Sentinel.AI

Automated log file collection and analysis for security evidence.
"""

import os
import re
import gzip
import json
import time
from typing import List, Dict, Any, Optional, Generator, Set
from datetime import datetime, timedelta
from pathlib import Path
import logging

from evidence.evidence_manager import EvidenceCollector

logger = logging.getLogger(__name__)


class LogFileCollector:
    """Log file collector for security evidence."""
    
    def __init__(self, collector: EvidenceCollector):
        self.collector = collector
        self.logger = logging.getLogger(f"{__name__}.LogFileCollector")
        
        # Common log file patterns
        self.common_log_patterns = [
            # Apache/Nginx access logs
            r'(\d+\.\d+\.\d+\.\d+)\s+\-\s+\-\s+\[(.*?)\]\s+"(.*?)"\s+(\d+)\s+(\d+)',
            # Apache/Nginx error logs
            r'\[(.*?)\]\s+\[(.*?)\]\s+(.*)',
            # Syslog format
            r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\w+)\s+(\w+):\s+(.*)',
            # IIS logs
            r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\d+\.\d+\.\d+\.\d+)\s+(GET|POST|PUT|DELETE)\s+(.*?)\s+(\d+)',
            # Windows Event Log CSV
            r'"([^"]+)","([^"]+)","([^"]+)","([^"]+)","([^"]+)"',
        ]
        
        # Security-relevant patterns
        self.security_patterns = {
            'sql_injection': [
                r"(?i)(union|select|insert|update|delete|drop|create|alter|exec|execute).*?(from|into|table|database)",
                r"(?i)(\b(and|or)\b.*?[=<>].*?[\'"]\s*[\'"]\s*[=<>])",
                r"(?i)(\'.*?or.*?\'=\')",
            ],
            'xss_attempt': [
                r"(?i)<script[^>]*>.*?</script>",
                r"(?i)javascript:",
                r"(?i)on(load|click|mouse|focus|blur|change|submit)=",
            ],
            'path_traversal': [
                r"\.\.[\\/]",
                r"(?i)(etc/passwd|windows/system32|boot\.ini)",
            ],
            'command_injection': [
                r"(?i)[;&|`$()].*?(ls|dir|cat|type|whoami|id|pwd|cd)",
                r"(?i)(bash|sh|cmd|powershell).*?-c",
            ],
            'brute_force': [
                r"(?i)(failed|invalid|incorrect|denied).*?(login|password|authentication)",
                r"(?i)multiple.*?(failed|attempts)",
            ],
            'suspicious_user_agents': [
                r"(?i)(sqlmap|nikto|nmap|burp|dirb|gobuster|ffuf)",
                r"(?i)(python-requests|curl|wget).*?[0-9]",
            ],
        }
    
    def collect_apache_access_logs(self,
                                 scan_id: str,
                                 finding_id: str,
                                 log_path: str,
                                 hours_back: int = 24,
                                 filter_ip: str = None) -> Optional[str]:
        """Collect and analyze Apache access logs."""
        
        try:
            log_entries = []
            security_events = []
            
            # Parse log file
            for entry in self._parse_log_file(log_path, hours_back):
                log_entries.append(entry)
                
                # Check for security patterns
                security_event = self._analyze_log_entry(entry)
                if security_event:
                    security_events.append(security_event)
            
            # Filter by IP if specified
            if filter_ip:
                log_entries = [e for e in log_entries if filter_ip in e.get('raw_line', '')]
                security_events = [e for e in security_events if filter_ip in e.get('source_ip', '')]
            
            # Create analysis report
            analysis = {
                'log_file': log_path,
                'collection_time': datetime.now().isoformat(),
                'total_entries': len(log_entries),
                'security_events': len(security_events),
                'timeframe_hours': hours_back,
                'filter_ip': filter_ip,
                'log_summary': self._create_log_summary(log_entries),
                'security_analysis': self._create_security_analysis(security_events),
                'sample_entries': log_entries[:100],  # First 100 entries
                'security_events_detail': security_events
            }
            
            # Store as evidence
            evidence_id = self.collector.vault.store_evidence(
                scan_id=scan_id,
                finding_id=finding_id,
                evidence_type=self.collector.vault.EvidenceType.LOG_FILE,
                data=json.dumps(analysis, indent=2),
                filename=f"apache_access_log_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                description=f"Apache access log analysis from {log_path}",
                tags=["log", "apache", "access", "security", "analysis"]
            )
            
            self.logger.info(f"Collected Apache access logs: {len(log_entries)} entries, {len(security_events)} security events")
            return evidence_id
            
        except Exception as e:
            self.logger.error(f"Failed to collect Apache access logs from {log_path}: {e}")
            return None
    
    def collect_error_logs(self,
                         scan_id: str,
                         finding_id: str,
                         log_path: str,
                         hours_back: int = 24,
                         error_levels: List[str] = None) -> Optional[str]:
        """Collect and analyze error logs."""
        
        if error_levels is None:
            error_levels = ['error', 'critical', 'alert', 'emergency']
        
        try:
            log_entries = []
            filtered_errors = []
            
            # Parse log file
            for entry in self._parse_log_file(log_path, hours_back):
                log_entries.append(entry)
                
                # Filter by error level
                raw_line = entry.get('raw_line', '').lower()
                if any(level in raw_line for level in error_levels):
                    filtered_errors.append(entry)
            
            # Create analysis
            analysis = {
                'log_file': log_path,
                'collection_time': datetime.now().isoformat(),
                'total_entries': len(log_entries),
                'error_entries': len(filtered_errors),
                'error_levels_filter': error_levels,
                'timeframe_hours': hours_back,
                'error_summary': self._create_error_summary(filtered_errors),
                'error_details': filtered_errors
            }
            
            # Store as evidence
            evidence_id = self.collector.vault.store_evidence(
                scan_id=scan_id,
                finding_id=finding_id,
                evidence_type=self.collector.vault.EvidenceType.LOG_FILE,
                data=json.dumps(analysis, indent=2),
                filename=f"error_log_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                description=f"Error log analysis from {log_path}",
                tags=["log", "error", "analysis", "security"]
            )
            
            self.logger.info(f"Collected error logs: {len(filtered_errors)} errors from {len(log_entries)} entries")
            return evidence_id
            
        except Exception as e:
            self.logger.error(f"Failed to collect error logs from {log_path}: {e}")
            return None
    
    def collect_security_logs(self,
                            scan_id: str,
                            finding_id: str,
                            log_paths: List[str],
                            hours_back: int = 24,
                            target_ips: List[str] = None) -> Optional[str]:
        """Collect and analyze security-related log entries from multiple files."""
        
        try:
            all_security_events = []
            log_summaries = {}
            
            for log_path in log_paths:
                if not os.path.exists(log_path):
                    self.logger.warning(f"Log file not found: {log_path}")
                    continue
                
                log_entries = []
                security_events = []
                
                # Parse log file
                for entry in self._parse_log_file(log_path, hours_back):
                    log_entries.append(entry)
                    
                    # Filter by target IPs if specified
                    if target_ips:
                        if not any(ip in entry.get('raw_line', '') for ip in target_ips):
                            continue
                    
                    # Check for security patterns
                    security_event = self._analyze_log_entry(entry)
                    if security_event:
                        security_event['log_file'] = log_path
                        security_events.append(security_event)
                        all_security_events.append(security_event)
                
                log_summaries[log_path] = {
                    'total_entries': len(log_entries),
                    'security_events': len(security_events)
                }
            
            # Create comprehensive analysis
            analysis = {
                'collection_time': datetime.now().isoformat(),
                'log_files': log_paths,
                'timeframe_hours': hours_back,
                'target_ips': target_ips,
                'total_security_events': len(all_security_events),
                'log_summaries': log_summaries,
                'security_analysis': self._create_security_analysis(all_security_events),
                'timeline': self._create_security_timeline(all_security_events),
                'security_events': all_security_events
            }
            
            # Store as evidence
            evidence_id = self.collector.vault.store_evidence(
                scan_id=scan_id,
                finding_id=finding_id,
                evidence_type=self.collector.vault.EvidenceType.LOG_FILE,
                data=json.dumps(analysis, indent=2),
                filename=f"security_log_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                description=f"Security log analysis from {len(log_paths)} log files",
                tags=["log", "security", "analysis", "multi-file", "timeline"]
            )
            
            self.logger.info(f"Collected security logs: {len(all_security_events)} events from {len(log_paths)} files")
            return evidence_id
            
        except Exception as e:
            self.logger.error(f"Failed to collect security logs: {e}")
            return None
    
    def _parse_log_file(self, log_path: str, hours_back: int = 24) -> Generator[Dict[str, Any], None, None]:
        """Parse log file and yield log entries within timeframe."""
        
        cutoff_time = datetime.now() - timedelta(hours=hours_back)
        
        try:
            # Handle compressed files
            if log_path.endswith('.gz'):
                file_obj = gzip.open(log_path, 'rt', encoding='utf-8', errors='ignore')
            else:
                file_obj = open(log_path, 'r', encoding='utf-8', errors='ignore')
            
            with file_obj as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Parse log entry
                    entry = self._parse_log_entry(line, line_num)
                    
                    # Filter by time if timestamp was parsed
                    if entry.get('timestamp') and entry['timestamp'] < cutoff_time:
                        continue
                    
                    yield entry
                    
        except Exception as e:
            self.logger.error(f"Error reading log file {log_path}: {e}")
    
    def _parse_log_entry(self, line: str, line_num: int) -> Dict[str, Any]:
        """Parse a single log entry."""
        
        entry = {
            'raw_line': line,
            'line_number': line_num,
            'timestamp': None,
            'parsed_fields': {}
        }
        
        # Try to extract timestamp
        timestamp = self._extract_timestamp(line)
        if timestamp:
            entry['timestamp'] = timestamp
        
        # Try common log patterns
        for pattern in self.common_log_patterns:
            match = re.search(pattern, line)
            if match:
                entry['parsed_fields']['regex_match'] = match.groups()
                break
        
        return entry
    
    def _extract_timestamp(self, line: str) -> Optional[datetime]:
        """Extract timestamp from log line."""
        
        # Common timestamp patterns
        timestamp_patterns = [
            # Apache/Nginx: [dd/MMM/yyyy:HH:mm:ss +timezone]
            (r'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})\s+[+\-]\d{4}\]', '%d/%b/%Y:%H:%M:%S'),
            # ISO format: 2023-12-07T10:30:15
            (r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})', '%Y-%m-%dT%H:%M:%S'),
            # Syslog: Dec  7 10:30:15
            (r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', '%b %d %H:%M:%S'),
            # Standard: 2023-12-07 10:30:15
            (r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', '%Y-%m-%d %H:%M:%S'),
        ]
        
        for pattern, format_str in timestamp_patterns:
            match = re.search(pattern, line)
            if match:
                try:
                    timestamp_str = match.group(1)
                    if 'b %d' in format_str:  # Syslog format needs current year
                        current_year = datetime.now().year
                        timestamp_str = f"{current_year} {timestamp_str}"
                        format_str = f"%Y {format_str}"
                    
                    return datetime.strptime(timestamp_str, format_str)
                except ValueError:
                    continue
        
        return None
    
    def _analyze_log_entry(self, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Analyze log entry for security patterns."""
        
        raw_line = entry['raw_line']
        security_event = None
        
        for category, patterns in self.security_patterns.items():
            for pattern in patterns:
                if re.search(pattern, raw_line):
                    if not security_event:
                        security_event = {
                            'timestamp': entry.get('timestamp'),
                            'line_number': entry['line_number'],
                            'category': category,
                            'pattern_matches': [],
                            'raw_line': raw_line,
                            'severity': self._get_pattern_severity(category)
                        }
                    
                    security_event['pattern_matches'].append({
                        'category': category,
                        'pattern': pattern,
                        'match': re.search(pattern, raw_line).group() if re.search(pattern, raw_line) else None
                    })
        
        return security_event
    
    def _get_pattern_severity(self, category: str) -> str:
        """Get severity level for security pattern category."""
        
        severity_map = {
            'sql_injection': 'HIGH',
            'xss_attempt': 'MEDIUM',
            'path_traversal': 'HIGH',
            'command_injection': 'CRITICAL',
            'brute_force': 'MEDIUM',
            'suspicious_user_agents': 'LOW'
        }
        
        return severity_map.get(category, 'LOW')
    
    def _create_log_summary(self, log_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create summary statistics for log entries."""
        
        summary = {
            'total_entries': len(log_entries),
            'time_range': {},
            'status_codes': {},
            'user_agents': {},
            'top_ips': {}
        }
        
        # Analyze entries
        timestamps = []
        ips = []
        
        for entry in log_entries:
            raw_line = entry['raw_line']
            
            if entry.get('timestamp'):
                timestamps.append(entry['timestamp'])
            
            # Extract IP addresses
            ip_matches = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', raw_line)
            ips.extend(ip_matches)
            
            # Extract status codes (HTTP)
            status_match = re.search(r'\s([1-5]\d{2})\s', raw_line)
            if status_match:
                status = status_match.group(1)
                summary['status_codes'][status] = summary['status_codes'].get(status, 0) + 1
        
        # Time range
        if timestamps:
            summary['time_range'] = {
                'start': min(timestamps).isoformat(),
                'end': max(timestamps).isoformat()
            }
        
        # Top IPs
        if ips:
            from collections import Counter
            ip_counts = Counter(ips)
            summary['top_ips'] = dict(ip_counts.most_common(10))
        
        return summary
    
    def _create_error_summary(self, error_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create summary for error log entries."""
        
        summary = {
            'total_errors': len(error_entries),
            'error_patterns': {},
            'time_distribution': {}
        }
        
        # Analyze error patterns
        for entry in error_entries:
            raw_line = entry['raw_line'].lower()
            
            # Common error patterns
            if 'permission denied' in raw_line:
                summary['error_patterns']['permission_denied'] = summary['error_patterns'].get('permission_denied', 0) + 1
            elif 'file not found' in raw_line or '404' in raw_line:
                summary['error_patterns']['file_not_found'] = summary['error_patterns'].get('file_not_found', 0) + 1
            elif 'connection' in raw_line and ('refused' in raw_line or 'timeout' in raw_line):
                summary['error_patterns']['connection_error'] = summary['error_patterns'].get('connection_error', 0) + 1
            elif 'memory' in raw_line or 'out of' in raw_line:
                summary['error_patterns']['resource_error'] = summary['error_patterns'].get('resource_error', 0) + 1
        
        return summary
    
    def _create_security_analysis(self, security_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create security analysis from security events."""
        
        analysis = {
            'total_events': len(security_events),
            'by_category': {},
            'by_severity': {},
            'by_hour': {},
            'top_source_ips': {}
        }
        
        from collections import Counter
        
        # Analyze by category and severity
        for event in security_events:
            category = event['category']
            severity = event['severity']
            
            analysis['by_category'][category] = analysis['by_category'].get(category, 0) + 1
            analysis['by_severity'][severity] = analysis['by_severity'].get(severity, 0) + 1
            
            # Extract source IPs
            ip_matches = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', event['raw_line'])
            if ip_matches:
                for ip in ip_matches[:1]:  # Take first IP as source
                    analysis['top_source_ips'][ip] = analysis['top_source_ips'].get(ip, 0) + 1
        
        # Convert to sorted lists for top items
        if analysis['top_source_ips']:
            ip_counter = Counter(analysis['top_source_ips'])
            analysis['top_source_ips'] = dict(ip_counter.most_common(10))
        
        return analysis
    
    def _create_security_timeline(self, security_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Create timeline of security events."""
        
        timeline = []
        
        # Sort events by timestamp
        sorted_events = sorted(
            [e for e in security_events if e.get('timestamp')],
            key=lambda x: x['timestamp']
        )
        
        for event in sorted_events:
            timeline.append({
                'timestamp': event['timestamp'].isoformat(),
                'category': event['category'],
                'severity': event['severity'],
                'description': f"{event['category']} detected",
                'source_line': event['raw_line'][:200]  # Truncate for readability
            })
        
        return timeline


# Factory function
def create_log_file_collector(collector: EvidenceCollector) -> LogFileCollector:
    """Factory function to create log file collector."""
    return LogFileCollector(collector)