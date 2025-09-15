"""
Cloud Scanner - Verifica configurações de segurança em cloud (AWS, Azure, GCP)
"""
import boto3
import json
from typing import Dict, List, Any
from botocore.exceptions import ClientError, NoCredentialsError

class CloudScanner:
    def __init__(self):
        self.name = "cloud_scanner"
        self.version = "1.0.0"
        
    def scan(self, target: str, config: Dict = None) -> Dict[str, Any]:
        """Executa scan de segurança em cloud"""
        findings = []
        evidence = {}
        
        try:
            provider = config.get('provider', 'aws')
            
            if provider == 'aws':
                findings.extend(self._scan_aws(config))
            elif provider == 'azure':
                findings.extend(self._scan_azure(config))
            elif provider == 'gcp':
                findings.extend(self._scan_gcp(config))
            
            return {
                "scanner": self.name,
                "target": target,
                "findings": findings,
                "evidence": evidence,
                "status": "completed"
            }
            
        except Exception as e:
            return {
                "scanner": self.name,
                "target": target,
                "error": str(e),
                "status": "failed"
            }
    
    def _scan_aws(self, config: Dict) -> List[Dict]:
        """Scan AWS com verificações CIS"""
        findings = []
        
        try:
            # Configurar sessão AWS
            session = boto3.Session(
                aws_access_key_id=config.get('aws_access_key'),
                aws_secret_access_key=config.get('aws_secret_key'),
                region_name=config.get('aws_region', 'us-east-1')
            )
            
            # S3 Buckets
            findings.extend(self._check_s3_buckets(session))
            
            # Security Groups
            findings.extend(self._check_security_groups(session))
            
            # IAM
            findings.extend(self._check_iam_policies(session))
            
            # CloudTrail
            findings.extend(self._check_cloudtrail(session))
            
        except NoCredentialsError:
            findings.append({
                'rule_id': 'aws-no-credentials',
                'severity': 'high',
                'description': 'AWS credentials not configured',
                'category': 'configuration'
            })
        except Exception as e:
            findings.append({
                'rule_id': 'aws-scan-failed',
                'severity': 'medium',
                'description': f'AWS scan failed: {str(e)}',
                'category': 'scan_error'
            })
            
        return findings
    
    def _check_s3_buckets(self, session: boto3.Session) -> List[Dict]:
        """Verifica configuração de buckets S3"""
        findings = []
        
        try:
            s3 = session.client('s3')
            buckets = s3.list_buckets()
            
            for bucket in buckets['Buckets']:
                bucket_name = bucket['Name']
                
                # Verificar se bucket é público
                try:
                    acl = s3.get_bucket_acl(Bucket=bucket_name)
                    for grant in acl.get('Grants', []):
                        grantee = grant.get('Grantee', {})
                        if grantee.get('URI') == 'http://acs.amazonaws.com/groups/global/AllUsers':
                            findings.append({
                                'rule_id': 's3-bucket-public-read',
                                'severity': 'high',
                                'description': f'S3 bucket {bucket_name} is publicly readable',
                                'category': 'access_control',
                                'resource': bucket_name
                            })
                except ClientError:
                    pass
                
                # Verificar encriptação
                try:
                    encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                except ClientError:
                    findings.append({
                        'rule_id': 's3-bucket-unencrypted',
                        'severity': 'medium',
                        'description': f'S3 bucket {bucket_name} is not encrypted',
                        'category': 'encryption',
                        'resource': bucket_name
                    })
                
                # Verificar versionamento
                try:
                    versioning = s3.get_bucket_versioning(Bucket=bucket_name)
                    if versioning.get('Status') != 'Enabled':
                        findings.append({
                            'rule_id': 's3-versioning-disabled',
                            'severity': 'low',
                            'description': f'S3 bucket {bucket_name} versioning disabled',
                            'category': 'backup_recovery',
                            'resource': bucket_name
                        })
                except ClientError:
                    pass
                    
        except Exception as e:
            findings.append({
                'rule_id': 's3-check-failed',
                'severity': 'info',
                'description': f'S3 check failed: {str(e)}',
                'category': 'scan_error'
            })
            
        return findings
    
    def _check_security_groups(self, session: boto3.Session) -> List[Dict]:
        """Verifica Security Groups"""
        findings = []
        
        try:
            ec2 = session.client('ec2')
            security_groups = ec2.describe_security_groups()
            
            for sg in security_groups['SecurityGroups']:
                sg_id = sg['GroupId']
                
                # Verificar regras permissivas
                for rule in sg.get('IpPermissions', []):
                    for ip_range in rule.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            port_range = f"{rule.get('FromPort', 'ALL')}-{rule.get('ToPort', 'ALL')}"
                            findings.append({
                                'rule_id': 'sg-open-to-world',
                                'severity': 'high',
                                'description': f'Security Group {sg_id} allows access from 0.0.0.0/0 on ports {port_range}',
                                'category': 'network_security',
                                'resource': sg_id
                            })
                            
        except Exception as e:
            findings.append({
                'rule_id': 'sg-check-failed',
                'severity': 'info',
                'description': f'Security Group check failed: {str(e)}',
                'category': 'scan_error'
            })
            
        return findings
    
    def _check_iam_policies(self, session: boto3.Session) -> List[Dict]:
        """Verifica políticas IAM"""
        findings = []
        
        try:
            iam = session.client('iam')
            
            # Verificar usuários com políticas muito permissivas
            users = iam.list_users()
            
            for user in users['Users']:
                user_name = user['UserName']
                
                # Verificar políticas attached
                attached_policies = iam.list_attached_user_policies(UserName=user_name)
                
                for policy in attached_policies['AttachedPolicies']:
                    if policy['PolicyName'] == 'AdministratorAccess':
                        findings.append({
                            'rule_id': 'iam-user-admin-access',
                            'severity': 'high',
                            'description': f'IAM user {user_name} has AdministratorAccess',
                            'category': 'privilege_escalation',
                            'resource': user_name
                        })
                        
        except Exception as e:
            findings.append({
                'rule_id': 'iam-check-failed',
                'severity': 'info',
                'description': f'IAM check failed: {str(e)}',
                'category': 'scan_error'
            })
            
        return findings
    
    def _check_cloudtrail(self, session: boto3.Session) -> List[Dict]:
        """Verifica CloudTrail"""
        findings = []
        
        try:
            cloudtrail = session.client('cloudtrail')
            trails = cloudtrail.describe_trails()
            
            if not trails['trailList']:
                findings.append({
                    'rule_id': 'cloudtrail-not-enabled',
                    'severity': 'high',
                    'description': 'CloudTrail is not enabled',
                    'category': 'logging_monitoring'
                })
            else:
                for trail in trails['trailList']:
                    trail_name = trail['Name']
                    
                    # Verificar se está habilitado
                    status = cloudtrail.get_trail_status(Name=trail_name)
                    if not status['IsLogging']:
                        findings.append({
                            'rule_id': 'cloudtrail-not-logging',
                            'severity': 'high',
                            'description': f'CloudTrail {trail_name} is not logging',
                            'category': 'logging_monitoring',
                            'resource': trail_name
                        })
                        
        except Exception as e:
            findings.append({
                'rule_id': 'cloudtrail-check-failed',
                'severity': 'info',
                'description': f'CloudTrail check failed: {str(e)}',
                'category': 'scan_error'
            })
            
        return findings
    
    def _scan_azure(self, config: Dict) -> List[Dict]:
        """Scan Azure (implementação básica)"""
        findings = []
        
        findings.append({
            'rule_id': 'azure-not-implemented',
            'severity': 'info',
            'description': 'Azure scanning not fully implemented yet',
            'category': 'feature_request'
        })
        
        return findings
    
    def _scan_gcp(self, config: Dict) -> List[Dict]:
        """Scan GCP (implementação básica)"""
        findings = []
        
        findings.append({
            'rule_id': 'gcp-not-implemented',
            'severity': 'info',
            'description': 'GCP scanning not fully implemented yet',
            'category': 'feature_request'
        })
        
        return findings