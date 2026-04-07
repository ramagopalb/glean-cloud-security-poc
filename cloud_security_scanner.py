"""
cloud_security_scanner.py

Simulates the AWS/Azure cloud security scanner for Glean's
Security Engineer, Cloud Security role. Demonstrates:
- IAM policy least-privilege analysis
- Security group auditing and dangerous exposure detection
- Encryption compliance checking
- CloudTrail log anomaly detection
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from enum import Enum
import math


class RiskLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PolicyEffect(Enum):
    ALLOW = "Allow"
    DENY = "Deny"


@dataclass
class IAMStatement:
    """A single IAM policy statement."""
    effect: PolicyEffect
    actions: List[str]
    resources: List[str]
    conditions: Dict[str, str] = field(default_factory=dict)

    def is_wildcard_action(self) -> bool:
        return "*" in self.actions or any(a.endswith(":*") for a in self.actions)

    def is_wildcard_resource(self) -> bool:
        return "*" in self.resources

    def is_over_permissive(self) -> bool:
        return self.effect == PolicyEffect.ALLOW and self.is_wildcard_action() and self.is_wildcard_resource()


@dataclass
class IAMPolicy:
    """An AWS IAM policy document."""
    policy_name: str
    statements: List[IAMStatement] = field(default_factory=list)

    def add_statement(self, statement: IAMStatement) -> None:
        self.statements.append(statement)

    def is_least_privilege(self) -> bool:
        return not any(s.is_over_permissive() for s in self.statements)

    def over_permissive_statements(self) -> List[IAMStatement]:
        return [s for s in self.statements if s.is_over_permissive()]


@dataclass
class IAMPolicyAnalyser:
    """Analyses IAM policies for least-privilege compliance."""
    account_id: str
    policies: List[IAMPolicy] = field(default_factory=list)

    def add_policy(self, policy: IAMPolicy) -> None:
        self.policies.append(policy)

    def score_policy(self, policy: IAMPolicy) -> int:
        """Score 0-100: higher is more permissive (worse)."""
        score = 0
        for s in policy.statements:
            if s.effect != PolicyEffect.ALLOW:
                continue
            if s.is_wildcard_action():
                score += 40
            if s.is_wildcard_resource():
                score += 40
            if not s.conditions:
                score += 20
        return min(score, 100)

    def detect_over_permissive(self) -> List[Dict]:
        """Find all over-permissive policies."""
        findings = []
        for policy in self.policies:
            score = self.score_policy(policy)
            if score > 0:
                findings.append({
                    "policy": policy.policy_name,
                    "risk_score": score,
                    "over_permissive_count": len(policy.over_permissive_statements()),
                    "recommendation": "Replace wildcard actions/resources with specific ARNs and actions",
                })
        return findings

    def validate_irsa_policy(self, policy: IAMPolicy, service_account: str) -> Tuple[bool, List[str]]:
        """Validate an IRSA (IAM Roles for Service Accounts) policy."""
        errors = []
        for s in policy.statements:
            if s.is_wildcard_resource() and s.effect == PolicyEffect.ALLOW:
                errors.append(f"Statement uses wildcard resource - restrict to specific ARNs for {service_account}")
            if not s.conditions and s.effect == PolicyEffect.ALLOW:
                errors.append(f"Statement lacks condition block - add aws:RequestedRegion or StringEquals condition")
        return len(errors) == 0, errors

    def compliance_summary(self) -> Dict:
        return {
            "account_id": self.account_id,
            "total_policies": len(self.policies),
            "least_privilege_policies": sum(1 for p in self.policies if p.is_least_privilege()),
            "over_permissive_policies": sum(1 for p in self.policies if not p.is_least_privilege()),
            "findings": len(self.detect_over_permissive()),
        }


@dataclass
class SecurityGroupRule:
    """A single security group inbound/outbound rule."""
    protocol: str  # tcp, udp, icmp, -1 (all)
    port_range: Tuple[int, int]  # (from_port, to_port)
    cidr: str
    description: str = ""

    def is_internet_exposed(self) -> bool:
        return self.cidr in ("0.0.0.0/0", "::/0")

    def is_all_traffic(self) -> bool:
        return self.protocol == "-1"

    def exposes_sensitive_port(self) -> bool:
        sensitive_ports = {22, 3389, 3306, 5432, 6379, 27017}
        from_port, to_port = self.port_range
        return any(p >= from_port and p <= to_port for p in sensitive_ports)


@dataclass
class SecurityGroupAuditor:
    """Audits AWS security groups for dangerous exposure."""
    security_groups: Dict[str, List[SecurityGroupRule]] = field(default_factory=dict)

    def add_sg(self, sg_id: str, rules: List[SecurityGroupRule]) -> None:
        self.security_groups[sg_id] = rules

    def find_internet_exposed(self) -> List[Dict]:
        """Find security groups exposing sensitive ports to the internet."""
        findings = []
        for sg_id, rules in self.security_groups.items():
            for rule in rules:
                if rule.is_internet_exposed():
                    risk = RiskLevel.CRITICAL if rule.exposes_sensitive_port() else RiskLevel.HIGH
                    if rule.is_all_traffic():
                        risk = RiskLevel.CRITICAL
                    findings.append({
                        "sg_id": sg_id,
                        "protocol": rule.protocol,
                        "port_range": rule.port_range,
                        "cidr": rule.cidr,
                        "risk_level": risk.value,
                        "remediation": f"Restrict cidr from {rule.cidr} to specific IP ranges or VPC CIDR",
                    })
        return findings

    def audit_sg(self, sg_id: str) -> Dict:
        rules = self.security_groups.get(sg_id, [])
        exposed = [r for r in rules if r.is_internet_exposed()]
        return {
            "sg_id": sg_id,
            "total_rules": len(rules),
            "internet_exposed_rules": len(exposed),
            "sensitive_port_exposed": any(r.exposes_sensitive_port() for r in exposed),
            "risk_level": RiskLevel.CRITICAL.value if any(r.exposes_sensitive_port() for r in exposed) else RiskLevel.LOW.value,
        }

    def total_findings(self) -> int:
        return len(self.find_internet_exposed())


@dataclass
class EncryptionComplianceChecker:
    """Checks encryption compliance for AWS resources."""
    s3_buckets: Dict[str, Dict] = field(default_factory=dict)
    rds_instances: Dict[str, Dict] = field(default_factory=dict)
    kms_keys: Dict[str, Dict] = field(default_factory=dict)

    def register_s3(self, bucket: str, encryption_enabled: bool, kms_key_id: str = "") -> None:
        self.s3_buckets[bucket] = {"encryption_enabled": encryption_enabled, "kms_key_id": kms_key_id}

    def register_rds(self, instance: str, encrypted: bool, kms_key_id: str = "") -> None:
        self.rds_instances[instance] = {"encrypted": encrypted, "kms_key_id": kms_key_id}

    def register_kms_key(self, key_id: str, rotation_enabled: bool, key_age_days: int) -> None:
        self.kms_keys[key_id] = {"rotation_enabled": rotation_enabled, "key_age_days": key_age_days}

    def unencrypted_buckets(self) -> List[str]:
        return [b for b, cfg in self.s3_buckets.items() if not cfg["encryption_enabled"]]

    def unencrypted_rds(self) -> List[str]:
        return [r for r, cfg in self.rds_instances.items() if not cfg["encrypted"]]

    def keys_without_rotation(self) -> List[str]:
        return [k for k, cfg in self.kms_keys.items() if not cfg["rotation_enabled"]]

    def old_keys(self, max_age_days: int = 365) -> List[str]:
        return [k for k, cfg in self.kms_keys.items() if cfg["key_age_days"] > max_age_days]

    def compliance_report(self) -> Dict:
        return {
            "s3_total": len(self.s3_buckets),
            "s3_unencrypted": len(self.unencrypted_buckets()),
            "rds_total": len(self.rds_instances),
            "rds_unencrypted": len(self.unencrypted_rds()),
            "kms_keys_total": len(self.kms_keys),
            "kms_no_rotation": len(self.keys_without_rotation()),
            "is_compliant": (
                len(self.unencrypted_buckets()) == 0
                and len(self.unencrypted_rds()) == 0
                and len(self.keys_without_rotation()) == 0
            ),
        }


@dataclass
class CloudTrailEvent:
    """A single CloudTrail log event."""
    event_name: str
    source_ip: str
    user_agent: str
    user_identity: str
    region: str
    error_code: str = ""
    timestamp: float = 0.0

    def is_failed_auth(self) -> bool:
        return self.error_code in ("AccessDenied", "UnauthorizedAccess", "InvalidClientTokenId")

    def is_privileged_action(self) -> bool:
        privileged = {"CreateUser", "AttachUserPolicy", "CreateRole", "AssumeRole", "DeleteTrail", "PutBucketPolicy"}
        return self.event_name in privileged


@dataclass
class CloudTrailAnomalyDetector:
    """Detects anomalies in CloudTrail logs."""
    events: List[CloudTrailEvent] = field(default_factory=list)
    failed_auth_threshold: int = 5

    def ingest(self, event: CloudTrailEvent) -> None:
        self.events.append(event)

    def failed_auth_count(self, source_ip: str) -> int:
        return sum(1 for e in self.events if e.source_ip == source_ip and e.is_failed_auth())

    def detect_brute_force(self) -> List[Dict]:
        """Detect IPs with excessive failed auth attempts."""
        ip_counts: Dict[str, int] = {}
        for e in self.events:
            if e.is_failed_auth():
                ip_counts[e.source_ip] = ip_counts.get(e.source_ip, 0) + 1
        return [
            {"source_ip": ip, "failed_attempts": count, "risk_level": RiskLevel.HIGH.value}
            for ip, count in ip_counts.items()
            if count >= self.failed_auth_threshold
        ]

    def detect_privileged_actions(self) -> List[Dict]:
        """Flag privileged IAM/control-plane actions."""
        return [
            {
                "event": e.event_name,
                "user": e.user_identity,
                "source_ip": e.source_ip,
                "region": e.region,
                "risk_level": RiskLevel.MEDIUM.value,
            }
            for e in self.events
            if e.is_privileged_action()
        ]

    def anomaly_score(self, source_ip: str) -> float:
        """Compute anomaly score 0-100 for an IP based on activity."""
        failed = self.failed_auth_count(source_ip)
        privileged = sum(1 for e in self.events if e.source_ip == source_ip and e.is_privileged_action())
        score = min(failed * 10 + privileged * 15, 100)
        return float(score)
