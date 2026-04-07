"""
Tests for Glean Cloud Security Platform POC.
Covers: IAMPolicyAnalyser, SecurityGroupAuditor, EncryptionComplianceChecker,
CloudTrailAnomalyDetector, OAuthOIDCValidator, RateLimiter,
APIKeyRotationManager, SecurityIncidentPipeline.
"""

import pytest
import time
from cloud_security_scanner import (
    IAMStatement,
    IAMPolicy,
    IAMPolicyAnalyser,
    PolicyEffect,
    SecurityGroupRule,
    SecurityGroupAuditor,
    EncryptionComplianceChecker,
    CloudTrailEvent,
    CloudTrailAnomalyDetector,
    RiskLevel,
)
from auth_security_toolkit import (
    OAuthToken,
    TokenType,
    OAuthOIDCValidator,
    RateLimiter,
    APIKey,
    APIKeyRotationManager,
    SecurityAlert,
    AlertSeverity,
    SecurityIncidentPipeline,
)


# ---------------------------------------------------------------------------
# IAM Policy Analyser tests
# ---------------------------------------------------------------------------

class TestIAMPolicyAnalyser:
    def _make_wildcard_policy(self, name="test-policy"):
        policy = IAMPolicy(name)
        policy.add_statement(IAMStatement(
            effect=PolicyEffect.ALLOW,
            actions=["*"],
            resources=["*"],
        ))
        return policy

    def _make_least_privilege_policy(self, name="lp-policy"):
        policy = IAMPolicy(name)
        policy.add_statement(IAMStatement(
            effect=PolicyEffect.ALLOW,
            actions=["s3:GetObject"],
            resources=["arn:aws:s3:::my-bucket/*"],
            conditions={"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
        ))
        return policy

    def test_wildcard_policy_not_least_privilege(self):
        policy = self._make_wildcard_policy()
        assert policy.is_least_privilege() is False

    def test_specific_policy_is_least_privilege(self):
        policy = self._make_least_privilege_policy()
        assert policy.is_least_privilege() is True

    def test_score_wildcard_policy_high(self):
        analyser = IAMPolicyAnalyser("123456789")
        policy = self._make_wildcard_policy()
        score = analyser.score_policy(policy)
        assert score >= 80

    def test_score_least_privilege_low(self):
        analyser = IAMPolicyAnalyser("123456789")
        policy = self._make_least_privilege_policy()
        score = analyser.score_policy(policy)
        assert score == 0

    def test_detect_over_permissive_returns_finding(self):
        analyser = IAMPolicyAnalyser("123456789")
        analyser.add_policy(self._make_wildcard_policy("admin-role"))
        findings = analyser.detect_over_permissive()
        assert len(findings) == 1
        assert findings[0]["policy"] == "admin-role"

    def test_compliance_summary(self):
        analyser = IAMPolicyAnalyser("123456789")
        analyser.add_policy(self._make_wildcard_policy("bad"))
        analyser.add_policy(self._make_least_privilege_policy("good"))
        summary = analyser.compliance_summary()
        assert summary["total_policies"] == 2
        assert summary["over_permissive_policies"] == 1
        assert summary["least_privilege_policies"] == 1


# ---------------------------------------------------------------------------
# Security Group Auditor tests
# ---------------------------------------------------------------------------

class TestSecurityGroupAuditor:
    def test_internet_exposed_ssh_is_critical(self):
        auditor = SecurityGroupAuditor()
        rule = SecurityGroupRule("tcp", (22, 22), "0.0.0.0/0", "SSH")
        auditor.add_sg("sg-001", [rule])
        findings = auditor.find_internet_exposed()
        assert len(findings) == 1
        assert findings[0]["risk_level"] == RiskLevel.CRITICAL.value

    def test_restricted_sg_no_findings(self):
        auditor = SecurityGroupAuditor()
        rule = SecurityGroupRule("tcp", (443, 443), "10.0.0.0/8", "HTTPS internal")
        auditor.add_sg("sg-002", [rule])
        findings = auditor.find_internet_exposed()
        assert len(findings) == 0

    def test_audit_sg_returns_correct_stats(self):
        auditor = SecurityGroupAuditor()
        auditor.add_sg("sg-003", [
            SecurityGroupRule("tcp", (22, 22), "0.0.0.0/0"),
            SecurityGroupRule("tcp", (443, 443), "10.0.0.0/8"),
        ])
        result = auditor.audit_sg("sg-003")
        assert result["total_rules"] == 2
        assert result["internet_exposed_rules"] == 1


# ---------------------------------------------------------------------------
# Encryption Compliance tests
# ---------------------------------------------------------------------------

class TestEncryptionComplianceChecker:
    def test_unencrypted_bucket_detected(self):
        checker = EncryptionComplianceChecker()
        checker.register_s3("my-bucket", encryption_enabled=False)
        assert "my-bucket" in checker.unencrypted_buckets()

    def test_encrypted_bucket_not_flagged(self):
        checker = EncryptionComplianceChecker()
        checker.register_s3("secure-bucket", encryption_enabled=True, kms_key_id="key-123")
        assert checker.unencrypted_buckets() == []

    def test_kms_key_without_rotation_flagged(self):
        checker = EncryptionComplianceChecker()
        checker.register_kms_key("key-abc", rotation_enabled=False, key_age_days=100)
        assert "key-abc" in checker.keys_without_rotation()

    def test_compliance_report_is_compliant(self):
        checker = EncryptionComplianceChecker()
        checker.register_s3("bucket", encryption_enabled=True)
        checker.register_rds("db", encrypted=True)
        checker.register_kms_key("key", rotation_enabled=True, key_age_days=30)
        report = checker.compliance_report()
        assert report["is_compliant"] is True


# ---------------------------------------------------------------------------
# CloudTrail Anomaly Detector tests
# ---------------------------------------------------------------------------

class TestCloudTrailAnomalyDetector:
    def _make_failed_auth(self, ip="1.2.3.4"):
        return CloudTrailEvent(
            event_name="ConsoleLogin",
            source_ip=ip,
            user_agent="aws-cli",
            user_identity="unknown",
            region="us-east-1",
            error_code="AccessDenied",
        )

    def test_brute_force_detected(self):
        detector = CloudTrailAnomalyDetector(failed_auth_threshold=3)
        for _ in range(5):
            detector.ingest(self._make_failed_auth("10.0.0.1"))
        findings = detector.detect_brute_force()
        assert len(findings) == 1
        assert findings[0]["source_ip"] == "10.0.0.1"

    def test_anomaly_score_increases_with_failures(self):
        detector = CloudTrailAnomalyDetector()
        for _ in range(3):
            detector.ingest(self._make_failed_auth("5.6.7.8"))
        score = detector.anomaly_score("5.6.7.8")
        assert score > 0

    def test_privileged_action_detected(self):
        detector = CloudTrailAnomalyDetector()
        event = CloudTrailEvent("CreateUser", "10.0.0.2", "boto3", "admin", "us-east-1")
        detector.ingest(event)
        findings = detector.detect_privileged_actions()
        assert len(findings) == 1


# ---------------------------------------------------------------------------
# OAuthOIDCValidator tests
# ---------------------------------------------------------------------------

class TestOAuthOIDCValidator:
    def _make_token(self, expired=False, scopes=None):
        expires = time.time() - 10 if expired else time.time() + 3600
        return OAuthToken(
            token_value="tok-abc123",
            token_type=TokenType.ACCESS,
            scopes=scopes or {"read", "write"},
            subject="user@example.com",
            issuer="https://auth.glean.com",
            expires_at=expires,
            audience="glean-api",
        )

    def test_valid_token_accepted(self):
        validator = OAuthOIDCValidator(
            trusted_issuers={"https://auth.glean.com"},
            audience="glean-api",
        )
        token = self._make_token()
        result = validator.validate_token(token, required_scopes={"read"})
        assert result["valid"] is True

    def test_expired_token_rejected(self):
        validator = OAuthOIDCValidator(trusted_issuers={"https://auth.glean.com"})
        token = self._make_token(expired=True)
        result = validator.validate_token(token)
        assert result["valid"] is False
        assert "token_expired" in result["errors"]

    def test_insufficient_scope_rejected(self):
        validator = OAuthOIDCValidator(trusted_issuers={"https://auth.glean.com"})
        token = self._make_token(scopes={"read"})
        result = validator.validate_token(token, required_scopes={"admin"})
        assert result["valid"] is False

    def test_revoked_token_rejected(self):
        validator = OAuthOIDCValidator(trusted_issuers={"https://auth.glean.com"})
        token = self._make_token()
        validator.revoke_token("tok-abc123")
        result = validator.validate_token(token)
        assert result["valid"] is False
        assert "token_revoked" in result["errors"]


# ---------------------------------------------------------------------------
# RateLimiter tests
# ---------------------------------------------------------------------------

class TestRateLimiter:
    def test_allows_within_limit(self):
        rl = RateLimiter(max_requests=5, window_seconds=60)
        base_time = 1000.0
        for i in range(5):
            assert rl.is_allowed("client-1", base_time + i) is True

    def test_blocks_over_limit(self):
        rl = RateLimiter(max_requests=3, window_seconds=60)
        base_time = 2000.0
        for _ in range(3):
            rl.is_allowed("client-2", base_time)
        assert rl.is_allowed("client-2", base_time) is False

    def test_reset_restores_capacity(self):
        rl = RateLimiter(max_requests=2, window_seconds=60)
        base_time = 3000.0
        rl.is_allowed("client-3", base_time)
        rl.is_allowed("client-3", base_time)
        assert rl.is_allowed("client-3", base_time) is False
        rl.reset_client("client-3")
        assert rl.is_allowed("client-3", base_time) is True


# ---------------------------------------------------------------------------
# APIKeyRotationManager tests
# ---------------------------------------------------------------------------

class TestAPIKeyRotationManager:
    def _make_key(self, key_id, raw_key, expires_offset_days):
        now = 1000000.0
        return APIKey(
            key_id=key_id,
            key_hash=APIKey.hash_key(raw_key),
            owner="service-account",
            created_at=now,
            expires_at=now + expires_offset_days * 86400,
        )

    def test_expiring_key_flagged(self):
        mgr = APIKeyRotationManager(rotation_warning_days=30)
        key = self._make_key("k1", "secret1", expires_offset_days=10)
        mgr.register_key(key)
        expiring = mgr.keys_needing_rotation(current_time=1000000.0)
        assert "k1" in expiring

    def test_valid_key_validation(self):
        mgr = APIKeyRotationManager()
        key = self._make_key("k2", "mysecret", expires_offset_days=60)
        mgr.register_key(key)
        result = mgr.validate_key("mysecret", current_time=1000000.0)
        assert result["valid"] is True
        assert result["owner"] == "service-account"

    def test_deactivated_key_rejected(self):
        mgr = APIKeyRotationManager()
        key = self._make_key("k3", "deactivated", expires_offset_days=60)
        mgr.register_key(key)
        mgr.deactivate_key("k3")
        result = mgr.validate_key("deactivated", current_time=1000000.0)
        assert result["valid"] is False


# ---------------------------------------------------------------------------
# SecurityIncidentPipeline tests
# ---------------------------------------------------------------------------

class TestSecurityIncidentPipeline:
    def _make_alert(self, resource, severity=AlertSeverity.HIGH, title="Test Alert"):
        return SecurityAlert(
            alert_id=f"alert-{resource}-{severity.value}",
            source="test",
            title=title,
            severity=severity,
            description="Test security finding",
            affected_resource=resource,
            remediation="Remediate immediately",
        )

    def test_risk_score_increases_with_severity(self):
        pipeline = SecurityIncidentPipeline()
        pipeline.ingest_alert(self._make_alert("arn:aws:s3:::bucket", AlertSeverity.CRITICAL))
        score = pipeline.risk_score("arn:aws:s3:::bucket")
        assert score >= 40

    def test_runbook_generated_with_steps(self):
        pipeline = SecurityIncidentPipeline()
        pipeline.ingest_alert(self._make_alert("sg-001", AlertSeverity.HIGH, "Open SSH port"))
        runbook = pipeline.generate_runbook("sg-001")
        assert len(runbook["remediation_steps"]) > 0

    def test_critical_alert_count(self):
        pipeline = SecurityIncidentPipeline()
        pipeline.ingest_alert(self._make_alert("r1", AlertSeverity.CRITICAL))
        pipeline.ingest_alert(self._make_alert("r2", AlertSeverity.MEDIUM))
        assert pipeline.critical_alert_count() == 1

    def test_top_risk_resources_ordering(self):
        pipeline = SecurityIncidentPipeline()
        pipeline.ingest_alert(self._make_alert("resource-A", AlertSeverity.CRITICAL))
        pipeline.ingest_alert(self._make_alert("resource-B", AlertSeverity.LOW))
        top = pipeline.top_risk_resources(top_n=2)
        assert top[0] == "resource-A"
