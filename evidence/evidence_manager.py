"""
Sentinel.AI Evidence Management System

Secure storage and management of security scan evidence including
screenshots, HTTP responses, network traffic, certificates, and logs.
"""

import os
import json
import hashlib
import logging
import zipfile
import mimetypes
from typing import Dict, List, Any, Optional, Union, BinaryIO
from datetime import datetime, timedelta
from pathlib import Path
from dataclasses import dataclass, asdict
from enum import Enum
import base64
import shutil

# Image processing for screenshots
from PIL import Image, ImageDraw, ImageFont
import io

# Encryption for sensitive data
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger(__name__)


class EvidenceType(Enum):
    """Types of evidence that can be stored."""
    HTTP_RESPONSE = "http_response"
    SCREENSHOT = "screenshot"
    NETWORK_DUMP = "network_dump"
    CODE_SNIPPET = "code_snippet"
    CERTIFICATE = "certificate"
    LOG_FILE = "log_file"
    CONFIGURATION = "configuration"
    BINARY_ARTIFACT = "binary_artifact"
    JSON_DATA = "json_data"
    TEXT_FILE = "text_file"


class AccessLevel(Enum):
    """Access control levels for evidence."""
    PUBLIC = "public"
    RESTRICTED = "restricted"
    CONFIDENTIAL = "confidential"
    SECRET = "secret"


@dataclass
class EvidenceMetadata:
    """Metadata for stored evidence."""
    evidence_id: str
    scan_id: str
    finding_id: Optional[str]
    evidence_type: EvidenceType
    filename: str
    file_size: int
    mime_type: str
    checksum: str
    access_level: AccessLevel
    created_at: datetime
    created_by: str
    description: str
    tags: List[str]
    retention_days: int
    encrypted: bool
    source_plugin: Optional[str] = None
    source_scanner: Optional[str] = None
    related_evidence: List[str] = None


@dataclass
class EvidenceSearchCriteria:
    """Search criteria for evidence."""
    scan_id: Optional[str] = None
    finding_id: Optional[str] = None
    evidence_type: Optional[EvidenceType] = None
    tags: Optional[List[str]] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    access_level: Optional[AccessLevel] = None
    filename_pattern: Optional[str] = None


class EncryptionManager:
    """Handles encryption/decryption of sensitive evidence."""
    
    def __init__(self, password: str):
        self.password = password.encode()
        self._key = None
    
    def _get_key(self) -> bytes:
        """Generate encryption key from password."""
        if self._key is None:
            salt = b'sentinel_ai_evidence_salt'  # In production, use random salt per file
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )
            self._key = base64.urlsafe_b64encode(kdf.derive(self.password))
        return self._key
    
    def encrypt_data(self, data: bytes) -> bytes:
        """Encrypt binary data."""
        fernet = Fernet(self._get_key())
        return fernet.encrypt(data)
    
    def decrypt_data(self, encrypted_data: bytes) -> bytes:
        """Decrypt binary data."""
        fernet = Fernet(self._get_key())
        return fernet.decrypt(encrypted_data)


class EvidenceCollector:
    """Collects various types of evidence during security scans."""
    
    def __init__(self, vault: 'EvidenceVault'):
        self.vault = vault
        self.logger = logging.getLogger(f"{__name__}.EvidenceCollector")
    
    def capture_http_response(self, 
                            scan_id: str, 
                            finding_id: str,
                            url: str, 
                            response_headers: Dict[str, str],
                            response_body: str,
                            status_code: int,
                            plugin_name: str = None) -> str:
        """Capture HTTP response as evidence."""
        
        evidence_data = {
            "url": url,
            "status_code": status_code,
            "headers": response_headers,
            "body": response_body[:10000],  # Limit body size
            "timestamp": datetime.now().isoformat(),
            "full_body_truncated": len(response_body) > 10000
        }
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.HTTP_RESPONSE,
            data=json.dumps(evidence_data, indent=2).encode(),
            filename=f"http_response_{hashlib.md5(url.encode()).hexdigest()[:8]}.json",
            description=f"HTTP response from {url}",
            tags=["http", "response", f"status_{status_code}"],
            source_plugin=plugin_name
        )
    
    def capture_screenshot(self,
                          scan_id: str,
                          finding_id: str,
                          image_data: bytes,
                          url: str = None,
                          description: str = "Security finding screenshot",
                          plugin_name: str = None) -> str:
        """Capture screenshot evidence."""
        
        # Add metadata overlay to screenshot
        annotated_image = self._annotate_screenshot(image_data, url, description)
        
        filename = f"screenshot_{hashlib.md5(image_data).hexdigest()[:8]}.png"
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.SCREENSHOT,
            data=annotated_image,
            filename=filename,
            description=description,
            tags=["screenshot", "visual", "finding"],
            access_level=AccessLevel.RESTRICTED,
            source_plugin=plugin_name
        )
    
    def capture_network_dump(self,
                           scan_id: str,
                           finding_id: str,
                           pcap_data: bytes,
                           description: str = "Network traffic capture",
                           plugin_name: str = None) -> str:
        """Capture network traffic dump."""
        
        filename = f"network_dump_{hashlib.md5(pcap_data).hexdigest()[:8]}.pcap"
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.NETWORK_DUMP,
            data=pcap_data,
            filename=filename,
            description=description,
            tags=["network", "traffic", "pcap"],
            access_level=AccessLevel.CONFIDENTIAL,
            source_plugin=plugin_name
        )
    
    def capture_code_snippet(self,
                           scan_id: str,
                           finding_id: str,
                           code: str,
                           file_path: str,
                           line_number: int = None,
                           language: str = None,
                           description: str = "Vulnerable code snippet",
                           plugin_name: str = None) -> str:
        """Capture vulnerable code snippet."""
        
        evidence_data = {
            "code": code,
            "file_path": file_path,
            "line_number": line_number,
            "language": language,
            "timestamp": datetime.now().isoformat()
        }
        
        filename = f"code_snippet_{hashlib.md5(code.encode()).hexdigest()[:8]}.json"
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.CODE_SNIPPET,
            data=json.dumps(evidence_data, indent=2).encode(),
            filename=filename,
            description=description,
            tags=["code", "vulnerability", language or "unknown"],
            source_plugin=plugin_name
        )
    
    def capture_certificate(self,
                          scan_id: str,
                          finding_id: str,
                          cert_data: bytes,
                          hostname: str,
                          cert_format: str = "pem",
                          description: str = "SSL/TLS certificate",
                          plugin_name: str = None) -> str:
        """Capture SSL/TLS certificate."""
        
        filename = f"certificate_{hostname}_{hashlib.md5(cert_data).hexdigest()[:8]}.{cert_format}"
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.CERTIFICATE,
            data=cert_data,
            filename=filename,
            description=description,
            tags=["certificate", "ssl", "tls", cert_format],
            source_plugin=plugin_name
        )
    
    def capture_log_file(self,
                        scan_id: str,
                        finding_id: str,
                        log_content: str,
                        log_source: str,
                        log_type: str = "application",
                        description: str = "Security-relevant log entries",
                        plugin_name: str = None) -> str:
        """Capture log file evidence."""
        
        evidence_data = {
            "log_content": log_content,
            "log_source": log_source,
            "log_type": log_type,
            "timestamp": datetime.now().isoformat(),
            "line_count": len(log_content.split('\n'))
        }
        
        filename = f"log_{log_type}_{hashlib.md5(log_content.encode()).hexdigest()[:8]}.json"
        
        return self.vault.store_evidence(
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=EvidenceType.LOG_FILE,
            data=json.dumps(evidence_data, indent=2).encode(),
            filename=filename,
            description=description,
            tags=["log", log_type, "security"],
            source_plugin=plugin_name
        )
    
    def _annotate_screenshot(self, image_data: bytes, url: str = None, description: str = None) -> bytes:
        """Add metadata annotation to screenshot."""
        try:
            # Open image
            image = Image.open(io.BytesIO(image_data))
            
            # Create annotation overlay
            draw = ImageDraw.Draw(image)
            
            # Try to use a default font, fallback to default if not available
            try:
                font = ImageFont.truetype("arial.ttf", 16)
            except:
                font = ImageFont.load_default()
            
            # Add timestamp
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            draw.text((10, 10), f"Captured: {timestamp}", fill="red", font=font)
            
            # Add URL if provided
            if url:
                draw.text((10, 30), f"URL: {url}", fill="red", font=font)
            
            # Add description if provided
            if description:
                draw.text((10, 50), f"Finding: {description[:50]}...", fill="red", font=font)
            
            # Save annotated image
            output = io.BytesIO()
            image.save(output, format="PNG")
            return output.getvalue()
            
        except Exception as e:
            logger.warning(f"Failed to annotate screenshot: {e}")
            return image_data  # Return original if annotation fails


class EvidenceVault:
    """Central vault for managing security evidence."""
    
    def __init__(self, 
                 vault_path: str = "evidence",
                 encryption_password: str = None,
                 auto_cleanup: bool = True):
        self.vault_path = Path(vault_path)
        self.vault_path.mkdir(parents=True, exist_ok=True)
        
        self.metadata_file = self.vault_path / "metadata.json"
        self.config_file = self.vault_path / "vault_config.json"
        
        # Initialize encryption if password provided
        self.encryption_manager = None
        if encryption_password:
            self.encryption_manager = EncryptionManager(encryption_password)
        
        self.auto_cleanup = auto_cleanup
        self.metadata_cache = {}
        
        # Load existing metadata
        self._load_metadata()
        
        # Initialize evidence collector
        self.collector = EvidenceCollector(self)
        
        logger.info(f"Evidence vault initialized at {self.vault_path}")
    
    def _load_metadata(self):
        """Load evidence metadata from storage."""
        if self.metadata_file.exists():
            try:
                with open(self.metadata_file, 'r') as f:
                    data = json.load(f)
                    
                # Convert JSON back to EvidenceMetadata objects
                for evidence_id, metadata_dict in data.items():
                    # Convert string dates back to datetime
                    metadata_dict['created_at'] = datetime.fromisoformat(metadata_dict['created_at'])
                    metadata_dict['evidence_type'] = EvidenceType(metadata_dict['evidence_type'])
                    metadata_dict['access_level'] = AccessLevel(metadata_dict['access_level'])
                    
                    self.metadata_cache[evidence_id] = EvidenceMetadata(**metadata_dict)
                    
                logger.info(f"Loaded {len(self.metadata_cache)} evidence records")
            except Exception as e:
                logger.error(f"Failed to load metadata: {e}")
                self.metadata_cache = {}
    
    def _save_metadata(self):
        """Save evidence metadata to storage."""
        try:
            # Convert EvidenceMetadata objects to JSON-serializable format
            data = {}
            for evidence_id, metadata in self.metadata_cache.items():
                metadata_dict = asdict(metadata)
                metadata_dict['created_at'] = metadata.created_at.isoformat()
                metadata_dict['evidence_type'] = metadata.evidence_type.value
                metadata_dict['access_level'] = metadata.access_level.value
                data[evidence_id] = metadata_dict
            
            with open(self.metadata_file, 'w') as f:
                json.dump(data, f, indent=2)
                
        except Exception as e:
            logger.error(f"Failed to save metadata: {e}")
    
    def store_evidence(self,
                      scan_id: str,
                      finding_id: str,
                      evidence_type: EvidenceType,
                      data: Union[bytes, str],
                      filename: str,
                      description: str = "",
                      tags: List[str] = None,
                      access_level: AccessLevel = AccessLevel.RESTRICTED,
                      retention_days: int = 365,
                      source_plugin: str = None) -> str:
        """Store evidence in the vault."""
        
        # Generate unique evidence ID
        evidence_id = self._generate_evidence_id(scan_id, filename)
        
        # Convert string data to bytes
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        # Calculate checksum
        checksum = hashlib.sha256(data).hexdigest()
        
        # Determine if encryption is needed
        encrypt_data = (access_level in [AccessLevel.CONFIDENTIAL, AccessLevel.SECRET] 
                       and self.encryption_manager is not None)
        
        # Encrypt data if required
        if encrypt_data:
            data = self.encryption_manager.encrypt_data(data)
        
        # Create directory structure
        evidence_dir = self.vault_path / scan_id
        evidence_dir.mkdir(parents=True, exist_ok=True)
        
        # Store file
        file_path = evidence_dir / filename
        with open(file_path, 'wb') as f:
            f.write(data)
        
        # Create metadata
        metadata = EvidenceMetadata(
            evidence_id=evidence_id,
            scan_id=scan_id,
            finding_id=finding_id,
            evidence_type=evidence_type,
            filename=filename,
            file_size=len(data),
            mime_type=mimetypes.guess_type(filename)[0] or "application/octet-stream",
            checksum=checksum,
            access_level=access_level,
            created_at=datetime.now(),
            created_by="sentinel_ai",
            description=description,
            tags=tags or [],
            retention_days=retention_days,
            encrypted=encrypt_data,
            source_plugin=source_plugin,
            related_evidence=[]
        )
        
        # Store metadata
        self.metadata_cache[evidence_id] = metadata
        self._save_metadata()
        
        logger.info(f"Stored evidence {evidence_id}: {filename}")
        return evidence_id
    
    def retrieve_evidence(self, evidence_id: str) -> Optional[bytes]:
        """Retrieve evidence by ID."""
        if evidence_id not in self.metadata_cache:
            logger.warning(f"Evidence {evidence_id} not found")
            return None
        
        metadata = self.metadata_cache[evidence_id]
        file_path = self.vault_path / metadata.scan_id / metadata.filename
        
        if not file_path.exists():
            logger.error(f"Evidence file not found: {file_path}")
            return None
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Decrypt if necessary
            if metadata.encrypted and self.encryption_manager:
                data = self.encryption_manager.decrypt_data(data)
            
            return data
            
        except Exception as e:
            logger.error(f"Failed to retrieve evidence {evidence_id}: {e}")
            return None
    
    def search_evidence(self, criteria: EvidenceSearchCriteria) -> List[EvidenceMetadata]:
        """Search evidence based on criteria."""
        results = []
        
        for evidence_id, metadata in self.metadata_cache.items():
            # Apply filters
            if criteria.scan_id and metadata.scan_id != criteria.scan_id:
                continue
            
            if criteria.finding_id and metadata.finding_id != criteria.finding_id:
                continue
            
            if criteria.evidence_type and metadata.evidence_type != criteria.evidence_type:
                continue
            
            if criteria.access_level and metadata.access_level != criteria.access_level:
                continue
            
            if criteria.tags and not any(tag in metadata.tags for tag in criteria.tags):
                continue
            
            if criteria.date_from and metadata.created_at < criteria.date_from:
                continue
            
            if criteria.date_to and metadata.created_at > criteria.date_to:
                continue
            
            if criteria.filename_pattern and criteria.filename_pattern not in metadata.filename:
                continue
            
            results.append(metadata)
        
        # Sort by creation date (newest first)
        results.sort(key=lambda x: x.created_at, reverse=True)
        return results
    
    def export_evidence(self, evidence_ids: List[str], export_path: str) -> str:
        """Export evidence to ZIP file."""
        export_file = Path(export_path)
        export_file.parent.mkdir(parents=True, exist_ok=True)
        
        with zipfile.ZipFile(export_file, 'w', zipfile.ZIP_DEFLATED) as zipf:
            # Add metadata
            metadata_export = {}
            
            for evidence_id in evidence_ids:
                if evidence_id not in self.metadata_cache:
                    continue
                
                metadata = self.metadata_cache[evidence_id]
                metadata_export[evidence_id] = asdict(metadata)
                metadata_export[evidence_id]['created_at'] = metadata.created_at.isoformat()
                metadata_export[evidence_id]['evidence_type'] = metadata.evidence_type.value
                metadata_export[evidence_id]['access_level'] = metadata.access_level.value
                
                # Add evidence file
                evidence_data = self.retrieve_evidence(evidence_id)
                if evidence_data:
                    zipf.writestr(f"{metadata.scan_id}/{metadata.filename}", evidence_data)
            
            # Add metadata file
            zipf.writestr("metadata.json", json.dumps(metadata_export, indent=2))
        
        logger.info(f"Exported {len(evidence_ids)} evidence files to {export_file}")
        return str(export_file)
    
    def cleanup_expired_evidence(self) -> int:
        """Remove expired evidence based on retention policy."""
        if not self.auto_cleanup:
            return 0
        
        removed_count = 0
        current_time = datetime.now()
        
        expired_evidence = []
        for evidence_id, metadata in self.metadata_cache.items():
            expiry_date = metadata.created_at + timedelta(days=metadata.retention_days)
            if current_time > expiry_date:
                expired_evidence.append(evidence_id)
        
        for evidence_id in expired_evidence:
            if self.delete_evidence(evidence_id):
                removed_count += 1
        
        if removed_count > 0:
            logger.info(f"Cleaned up {removed_count} expired evidence files")
        
        return removed_count
    
    def delete_evidence(self, evidence_id: str) -> bool:
        """Delete evidence by ID."""
        if evidence_id not in self.metadata_cache:
            return False
        
        metadata = self.metadata_cache[evidence_id]
        file_path = self.vault_path / metadata.scan_id / metadata.filename
        
        try:
            # Remove file
            if file_path.exists():
                file_path.unlink()
            
            # Remove from metadata
            del self.metadata_cache[evidence_id]
            self._save_metadata()
            
            logger.info(f"Deleted evidence {evidence_id}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to delete evidence {evidence_id}: {e}")
            return False
    
    def get_storage_stats(self) -> Dict[str, Any]:
        """Get vault storage statistics."""
        total_files = len(self.metadata_cache)
        total_size = 0
        
        type_counts = {}
        access_level_counts = {}
        
        for metadata in self.metadata_cache.values():
            total_size += metadata.file_size
            
            # Count by type
            type_key = metadata.evidence_type.value
            type_counts[type_key] = type_counts.get(type_key, 0) + 1
            
            # Count by access level
            access_key = metadata.access_level.value
            access_level_counts[access_key] = access_level_counts.get(access_key, 0) + 1
        
        return {
            "total_files": total_files,
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "by_type": type_counts,
            "by_access_level": access_level_counts,
            "vault_path": str(self.vault_path)
        }
    
    def _generate_evidence_id(self, scan_id: str, filename: str) -> str:
        """Generate unique evidence ID."""
        timestamp = datetime.now().isoformat()
        content = f"{scan_id}_{filename}_{timestamp}"
        return hashlib.md5(content.encode()).hexdigest()


# Factory functions
def create_evidence_vault(vault_path: str = "evidence", 
                         encryption_password: str = None) -> EvidenceVault:
    """Factory function to create evidence vault."""
    return EvidenceVault(vault_path, encryption_password)


def create_evidence_collector(vault: EvidenceVault) -> EvidenceCollector:
    """Factory function to create evidence collector."""
    return EvidenceCollector(vault)