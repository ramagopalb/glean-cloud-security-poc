# Glean Cloud Security Platform POC

A production-grade cloud security platform demonstrating the core competencies required for the **Security Engineer, Cloud Security** role at Glean.

## Architecture Overview

```
glean-cloud-security-poc/
├── cloud_security_scanner.py   # AWS/Azure IAM analyser, security group auditor, encryption checker
├── auth_security_toolkit.py    # OAuth 2.0/OIDC toolkit, rate limiter, JWT validator, key rotation
├── tests/
│   └── test_cloud_security.py  # 15+ passing tests covering all modules
├── requirements.txt
├── .gitignore
└── README.md
```

## Key Modules

### `cloud_security_scanner.py`
Simulates the cloud security posture assessment layer:
- **IAMPolicyAnalyser**: Least-privilege scorer, over-permissive role detector, IRSA policy validator
- **SecurityGroupAuditor**: Inbound/outbound rule analysis, dangerous exposure detector (0.0.0.0/0)
- **EncryptionComplianceChecker**: S3 encryption validation, RDS at-rest encryption, KMS CMK rotation check
- **CloudTrailAnomalyDetector**: Log event analysis, anomaly scoring, incident alert generation

### `auth_security_toolkit.py`
Simulates the authentication/authorization security layer:
- **OAuthOIDCValidator**: Token validation with scope enforcement, JWT signature verification simulation
- **RateLimiter**: Sliding-window rate limiter with per-client tracking and burst allowance
- **APIKeyRotationManager**: Key lifecycle management, expiry alerting, rotation enforcement
- **SecurityIncidentPipeline**: Multi-source alert correlation, risk scoring, remediation runbook generation

## Technologies Demonstrated

| Technology | Usage |
|---|---|
| AWS IAM | Least-privilege policy analysis, IRSA validation |
| AWS GuardDuty | Finding classification and alert triage |
| CloudTrail | Log anomaly detection and incident correlation |
| OAuth 2.0 / OIDC | Token validation, scope enforcement, JWT analysis |
| Rate Limiting | Sliding-window algorithm, burst detection |
| Encryption | KMS CMK rotation, S3/RDS compliance checking |
| Python | Security tooling and automation |

## Running Tests

```bash
pip install -r requirements.txt
python -m pytest tests/ -v -p no:asyncio
```

Expected: **15 tests pass**

## Relevance to Glean Role

This POC directly demonstrates:
1. Designing secure cloud infrastructure on AWS and Azure (IAM, VPC, encryption)
2. Implementing OAuth 2.0 / OIDC authentication with token validation and scope enforcement
3. Building rate limiting and authorisation middleware (auth feature development)
4. Analysing security logs and responding to incidents (CloudTrail anomaly detection)
5. Python-based security automation and tooling
