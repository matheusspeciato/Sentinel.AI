"""
Network Traffic Collector for Sentinel.AI

Network packet capture and analysis for security evidence using Scapy.
"""

import time
import logging
import threading
from typing import List, Dict, Any, Optional, Callable
from datetime import datetime
import json

try:
    import scapy.all as scapy
    from scapy.utils import wrpcap, rdpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    scapy = None

from evidence.evidence_manager import EvidenceCollector

logger = logging.getLogger(__name__)


class NetworkTrafficCollector:
    """Network traffic collector for security evidence."""
    
    def __init__(self, collector: EvidenceCollector):
        self.collector = collector
        self.logger = logging.getLogger(f"{__name__}.NetworkTrafficCollector")
        self.capture_thread = None
        self.capturing = False
        self.packets = []
        
        if not SCAPY_AVAILABLE:
            self.logger.warning("Scapy not available - network capture disabled")
    
    def start_capture(self, 
                     interface: str = None,
                     filter_expression: str = None,
                     max_packets: int = 1000,
                     timeout: int = 60) -> bool:
        """Start network packet capture."""
        
        if not SCAPY_AVAILABLE:
            self.logger.error("Scapy not available for network capture")
            return False
        
        if self.capturing:
            self.logger.warning("Capture already in progress")
            return False
        
        try:
            self.packets = []
            self.capturing = True
            
            # Start capture in separate thread
            self.capture_thread = threading.Thread(
                target=self._capture_packets,
                args=(interface, filter_expression, max_packets, timeout)
            )
            self.capture_thread.start()
            
            self.logger.info(f"Started network capture on interface {interface or 'default'}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to start network capture: {e}")
            self.capturing = False
            return False
    
    def stop_capture(self) -> List:
        """Stop network packet capture and return packets."""
        
        if not self.capturing:
            self.logger.warning("No capture in progress")
            return []
        
        self.capturing = False
        
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=10)
        
        captured_packets = self.packets.copy()
        self.packets = []
        
        self.logger.info(f"Stopped network capture, collected {len(captured_packets)} packets")
        return captured_packets
    
    def _capture_packets(self, 
                        interface: str,
                        filter_expression: str,
                        max_packets: int,
                        timeout: int):
        """Internal method to capture packets."""
        
        def packet_handler(packet):
            if not self.capturing:
                return False  # Stop capture
            
            self.packets.append(packet)
            
            if len(self.packets) >= max_packets:
                self.capturing = False
                return False
        
        try:
            scapy.sniff(
                iface=interface,
                filter=filter_expression,
                prn=packet_handler,
                timeout=timeout,
                stop_filter=lambda p: not self.capturing
            )
        except Exception as e:
            self.logger.error(f"Error during packet capture: {e}")
            self.capturing = False
    
    def capture_http_traffic(self,
                           scan_id: str,
                           finding_id: str,
                           target_host: str,
                           duration: int = 30,
                           interface: str = None) -> Optional[str]:
        """Capture HTTP traffic to/from specific host."""
        
        if not SCAPY_AVAILABLE:
            return None
        
        # Filter for HTTP traffic to/from target
        filter_expr = f"host {target_host} and port 80"
        
        if self.start_capture(interface, filter_expr, max_packets=500, timeout=duration):
            # Wait for capture duration
            time.sleep(duration)
            packets = self.stop_capture()
            
            if packets:
                return self._store_packets_as_evidence(
                    scan_id, finding_id, packets,
                    f"HTTP traffic capture for {target_host}",
                    ["http", "traffic", "network"]
                )
        
        return None
    
    def capture_dns_traffic(self,
                          scan_id: str,
                          finding_id: str,
                          duration: int = 30,
                          interface: str = None) -> Optional[str]:
        """Capture DNS traffic for analysis."""
        
        if not SCAPY_AVAILABLE:
            return None
        
        filter_expr = "port 53"
        
        if self.start_capture(interface, filter_expr, max_packets=200, timeout=duration):
            time.sleep(duration)
            packets = self.stop_capture()
            
            if packets:
                return self._store_packets_as_evidence(
                    scan_id, finding_id, packets,
                    "DNS traffic capture",
                    ["dns", "traffic", "network"]
                )
        
        return None
    
    def capture_ssl_handshake(self,
                            scan_id: str,
                            finding_id: str,
                            target_host: str,
                            port: int = 443,
                            duration: int = 10,
                            interface: str = None) -> Optional[str]:
        """Capture SSL/TLS handshake for analysis."""
        
        if not SCAPY_AVAILABLE:
            return None
        
        filter_expr = f"host {target_host} and port {port}"
        
        if self.start_capture(interface, filter_expr, max_packets=100, timeout=duration):
            time.sleep(duration)
            packets = self.stop_capture()
            
            if packets:
                return self._store_packets_as_evidence(
                    scan_id, finding_id, packets,
                    f"SSL/TLS handshake capture for {target_host}:{port}",
                    ["ssl", "tls", "handshake", "network"]
                )
        
        return None
    
    def _store_packets_as_evidence(self,
                                 scan_id: str,
                                 finding_id: str,
                                 packets: List,
                                 description: str,
                                 tags: List[str]) -> str:
        """Store captured packets as evidence."""
        
        # Save packets to temporary file
        import tempfile
        import os
        
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pcap') as temp_file:
            temp_path = temp_file.name
        
        try:
            # Write packets to PCAP file
            wrpcap(temp_path, packets)
            
            # Read PCAP data
            with open(temp_path, 'rb') as f:
                pcap_data = f.read()
            
            # Store as evidence
            evidence_id = self.collector.capture_network_dump(
                scan_id=scan_id,
                finding_id=finding_id,
                pcap_data=pcap_data,
                description=description,
                plugin_name="network_traffic_collector"
            )
            
            # Also create a summary as JSON
            summary = self._create_traffic_summary(packets)
            summary_evidence_id = self.collector.vault.store_evidence(
                scan_id=scan_id,
                finding_id=finding_id,
                evidence_type=self.collector.vault.EvidenceType.JSON_DATA,
                data=json.dumps(summary, indent=2),
                filename=f"traffic_summary_{evidence_id[:8]}.json",
                description=f"Traffic summary for {description}",
                tags=tags + ["summary", "analysis"]
            )
            
            self.logger.info(f"Stored network capture with evidence ID: {evidence_id}")
            return evidence_id
            
        finally:
            # Clean up temporary file
            try:
                os.unlink(temp_path)
            except:
                pass
    
    def _create_traffic_summary(self, packets: List) -> Dict[str, Any]:
        """Create summary analysis of captured packets."""
        
        summary = {
            "total_packets": len(packets),
            "capture_time": datetime.now().isoformat(),
            "protocols": {},
            "hosts": {},
            "ports": {},
            "connections": []
        }
        
        for packet in packets:
            try:
                # Protocol analysis
                if packet.haslayer(scapy.IP):
                    protocol = "IP"
                    src_ip = packet[scapy.IP].src
                    dst_ip = packet[scapy.IP].dst
                    
                    # Count protocols
                    if packet.haslayer(scapy.TCP):
                        protocol = "TCP"
                        src_port = packet[scapy.TCP].sport
                        dst_port = packet[scapy.TCP].dport
                    elif packet.haslayer(scapy.UDP):
                        protocol = "UDP"
                        src_port = packet[scapy.UDP].sport
                        dst_port = packet[scapy.UDP].dport
                    elif packet.haslayer(scapy.ICMP):
                        protocol = "ICMP"
                        src_port = dst_port = None
                    else:
                        src_port = dst_port = None
                    
                    # Count by protocol
                    summary["protocols"][protocol] = summary["protocols"].get(protocol, 0) + 1
                    
                    # Count by host
                    summary["hosts"][src_ip] = summary["hosts"].get(src_ip, 0) + 1
                    summary["hosts"][dst_ip] = summary["hosts"].get(dst_ip, 0) + 1
                    
                    # Count by port
                    if src_port:
                        summary["ports"][src_port] = summary["ports"].get(src_port, 0) + 1
                    if dst_port:
                        summary["ports"][dst_port] = summary["ports"].get(dst_port, 0) + 1
                    
                    # Track connections
                    if src_port and dst_port:
                        connection = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"
                        if connection not in [c["connection"] for c in summary["connections"]]:
                            summary["connections"].append({
                                "connection": connection,
                                "protocol": protocol,
                                "packets": 1
                            })
                        else:
                            # Increment packet count for existing connection
                            for conn in summary["connections"]:
                                if conn["connection"] == connection:
                                    conn["packets"] += 1
                                    break
            
            except Exception as e:
                # Skip packets that can't be analyzed
                continue
        
        return summary
    
    def analyze_pcap_file(self,
                         scan_id: str,
                         finding_id: str,
                         pcap_file_path: str,
                         description: str = None) -> Optional[str]:
        """Analyze existing PCAP file and store as evidence."""
        
        if not SCAPY_AVAILABLE:
            return None
        
        try:
            # Read PCAP file
            packets = rdpcap(pcap_file_path)
            
            # Read file data
            with open(pcap_file_path, 'rb') as f:
                pcap_data = f.read()
            
            # Store as evidence
            evidence_id = self.collector.capture_network_dump(
                scan_id=scan_id,
                finding_id=finding_id,
                pcap_data=pcap_data,
                description=description or f"Network traffic analysis from {pcap_file_path}",
                plugin_name="network_traffic_collector"
            )
            
            return evidence_id
            
        except Exception as e:
            self.logger.error(f"Failed to analyze PCAP file {pcap_file_path}: {e}")
            return None


# Factory function
def create_network_traffic_collector(collector: EvidenceCollector) -> NetworkTrafficCollector:
    """Factory function to create network traffic collector."""
    return NetworkTrafficCollector(collector)