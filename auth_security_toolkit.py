"""
auth_security_toolkit.py

Simulates the authentication and authorization security toolkit for Glean's
Security Engineer, Cloud Security role. Demonstrates:
- OAuth 2.0 / OpenID Connect token validation and scope enforcement
- Sliding-window rate limiter with burst detection
- API key rotation lifecycle management
- Multi-source security incident correlation and runbook generation
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from enum import Enum
import time
import hashlib


class TokenType(Enum):
    ACCESS = "access"
    REFRESH = "refresh"
    ID = "id"


class AlertSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class OAuthToken:
    """Simulated OAuth 2.0 / OIDC token."""
    token_value: str
    token_type: TokenType
    scopes: Set[str]
    subject: str  # user or service account
    issuer: str
    expires_at: float  # unix timestamp
    audience: str = ""
    claims: Dict = field(default_factory=dict)

    def is_expired(self, current_time: float = 0.0) -> bool:
        now = current_time or time.time()
        return now > self.expires_at

    def has_scope(self, required_scope: str) -> bool:
        return required_scope in self.scopes

    def has_all_scopes(self, required_scopes: Set[str]) -> bool:
        return required_scopes.issubset(self.scopes)


@dataclass
class OAuthOIDCValidator:
    """Validates OAuth 2.0 / OIDC tokens with scope enforcement."""
    trusted_issuers: Set[str] = field(default_factory=set)
    audience: str = ""
    revoked_tokens: Set[str] = field(default_factory=set)

    def add_trusted_issuer(self, issuer: str) -> None:
        self.trusted_issuers.add(issuer)

    def revoke_token(self, token_value: str) -> None:
        self.revoked_tokens.add(token_value)

    def validate_token(
        self,
        token: OAuthToken,
        required_scopes: Optional[Set[str]] = None,
        current_time: float = 0.0,
    ) -> Dict:
        """Validate token and return result with reason."""
        errors = []

        if token.token_value in self.revoked_tokens:
            errors.append("token_revoked")

        if token.is_expired(current_time):
            errors.append("token_expired")

        if token.issuer not in self.trusted_issuers:
            errors.append(f"untrusted_issuer:{token.issuer}")

        if self.audience and token.audience and token.audience != self.audience:
            errors.append(f"audience_mismatch:expected={self.audience},got={token.audience}")

        if required_scopes and not token.has_all_scopes(required_scopes):
            missing = required_scopes - token.scopes
            errors.append(f"insufficient_scopes:missing={missing}")

        return {
            "valid": len(errors) == 0,
            "subject": token.subject,
            "errors": errors,
            "scopes": list(token.scopes),
        }

    def extract_subject(self, token: OAuthToken) -> Optional[str]:
        if not self.validate_token(token)["valid"]:
            return None
        return token.subject


@dataclass
class RateLimiter:
    """Sliding-window rate limiter with per-client tracking."""
    max_requests: int  # requests per window
    window_seconds: float  # window size in seconds
    _client_windows: Dict[str, List[float]] = field(default_factory=dict)

    def _clean_window(self, client_id: str, current_time: float) -> None:
        """Remove timestamps outside the current window."""
        window_start = current_time - self.window_seconds
        if client_id in self._client_windows:
            self._client_windows[client_id] = [
                t for t in self._client_windows[client_id]
                if t > window_start
            ]

    def is_allowed(self, client_id: str, current_time: float = 0.0) -> bool:
        """Check if a request is allowed for this client."""
        now = current_time or time.time()
        self._clean_window(client_id, now)
        if client_id not in self._client_windows:
            self._client_windows[client_id] = []
        if len(self._client_windows[client_id]) < self.max_requests:
            self._client_windows[client_id].append(now)
            return True
        return False

    def current_count(self, client_id: str, current_time: float = 0.0) -> int:
        """Return current request count in the window."""
        now = current_time or time.time()
        self._clean_window(client_id, now)
        return len(self._client_windows.get(client_id, []))

    def remaining_capacity(self, client_id: str, current_time: float = 0.0) -> int:
        """Return remaining allowed requests in the current window."""
        return max(0, self.max_requests - self.current_count(client_id, current_time))

    def reset_client(self, client_id: str) -> None:
        """Reset rate limit for a client (e.g., after authentication upgrade)."""
        if client_id in self._client_windows:
            del self._client_windows[client_id]


@dataclass
class APIKey:
    """An API key with lifecycle management."""
    key_id: str
    key_hash: str  # store hash, not plaintext
    owner: str
    created_at: float
    expires_at: float
    is_active: bool = True
    last_used_at: float = 0.0

    def is_expired(self, current_time: float = 0.0) -> bool:
        now = current_time or time.time()
        return now > self.expires_at

    def days_until_expiry(self, current_time: float = 0.0) -> float:
        now = current_time or time.time()
        return (self.expires_at - now) / 86400

    @staticmethod
    def hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode()).hexdigest()


@dataclass
class APIKeyRotationManager:
    """Manages API key lifecycle and rotation enforcement."""
    rotation_warning_days: int = 30
    max_key_age_days: int = 90
    keys: Dict[str, APIKey] = field(default_factory=dict)

    def register_key(self, key: APIKey) -> None:
        self.keys[key.key_id] = key

    def keys_needing_rotation(self, current_time: float = 0.0) -> List[str]:
        """Return key IDs expiring within rotation_warning_days."""
        now = current_time or time.time()
        result = []
        for key_id, key in self.keys.items():
            if key.is_active and not key.is_expired(now):
                days_left = key.days_until_expiry(now)
                if days_left <= self.rotation_warning_days:
                    result.append(key_id)
        return result

    def expired_active_keys(self, current_time: float = 0.0) -> List[str]:
        """Return active keys that have already expired (policy violation)."""
        now = current_time or time.time()
        return [k for k, key in self.keys.items() if key.is_active and key.is_expired(now)]

    def deactivate_key(self, key_id: str) -> bool:
        if key_id in self.keys:
            self.keys[key_id].is_active = False
            return True
        return False

    def validate_key(self, raw_key: str, current_time: float = 0.0) -> Dict:
        """Validate a raw API key against stored hashes."""
        key_hash = APIKey.hash_key(raw_key)
        for key_id, key in self.keys.items():
            if key.key_hash == key_hash:
                if not key.is_active:
                    return {"valid": False, "reason": "key_inactive", "key_id": key_id}
                if key.is_expired(current_time):
                    return {"valid": False, "reason": "key_expired", "key_id": key_id}
                key.last_used_at = current_time or time.time()
                return {"valid": True, "key_id": key_id, "owner": key.owner}
        return {"valid": False, "reason": "key_not_found"}

    def rotation_compliance_report(self, current_time: float = 0.0) -> Dict:
        return {
            "total_keys": len(self.keys),
            "active_keys": sum(1 for k in self.keys.values() if k.is_active),
            "expiring_soon": len(self.keys_needing_rotation(current_time)),
            "expired_active": len(self.expired_active_keys(current_time)),
            "is_compliant": len(self.expired_active_keys(current_time)) == 0,
        }


@dataclass
class SecurityAlert:
    """A security alert from any detection source."""
    alert_id: str
    source: str  # cloudtrail, guardduty, sg_auditor, iam_analyser
    title: str
    severity: AlertSeverity
    description: str
    affected_resource: str
    timestamp: float = field(default_factory=time.time)
    remediation: str = ""


@dataclass
class SecurityIncidentPipeline:
    """Multi-source security incident correlation and runbook generation."""
    alerts: List[SecurityAlert] = field(default_factory=list)

    def ingest_alert(self, alert: SecurityAlert) -> None:
        self.alerts.append(alert)

    def correlate_by_resource(self) -> Dict[str, List[SecurityAlert]]:
        """Group alerts by affected resource."""
        groups: Dict[str, List[SecurityAlert]] = {}
        for alert in self.alerts:
            resource = alert.affected_resource
            if resource not in groups:
                groups[resource] = []
            groups[resource].append(alert)
        return groups

    def risk_score(self, resource: str) -> float:
        """Compute risk score 0-100 for a resource based on alert severities."""
        groups = self.correlate_by_resource()
        resource_alerts = groups.get(resource, [])
        score = 0.0
        weights = {
            AlertSeverity.CRITICAL: 40,
            AlertSeverity.HIGH: 25,
            AlertSeverity.MEDIUM: 15,
            AlertSeverity.LOW: 5,
        }
        for alert in resource_alerts:
            score += weights.get(alert.severity, 0)
        return min(score, 100.0)

    def generate_runbook(self, resource: str) -> Dict:
        """Generate a remediation runbook for a resource."""
        groups = self.correlate_by_resource()
        resource_alerts = groups.get(resource, [])
        steps = []
        for alert in sorted(resource_alerts, key=lambda a: a.severity.value):
            if alert.remediation:
                steps.append(f"[{alert.severity.value.upper()}] {alert.title}: {alert.remediation}")
        return {
            "resource": resource,
            "risk_score": self.risk_score(resource),
            "alert_count": len(resource_alerts),
            "remediation_steps": steps,
            "priority": "immediate" if self.risk_score(resource) >= 60 else "scheduled",
        }

    def critical_alert_count(self) -> int:
        return sum(1 for a in self.alerts if a.severity == AlertSeverity.CRITICAL)

    def top_risk_resources(self, top_n: int = 3) -> List[str]:
        """Return top N resources by risk score."""
        groups = self.correlate_by_resource()
        scored = [(r, self.risk_score(r)) for r in groups]
        scored.sort(key=lambda x: x[1], reverse=True)
        return [r for r, _ in scored[:top_n]]
