# CloudEdge Deployment Guide (Phases 1–4)

Replace all placeholders before applying policies or uploading web assets:

| Placeholder | Example / Source |
|---|---|
| `<ACCOUNT_ID>` | Your 12-digit AWS account ID |
| `<REGION>` | Primary region (built and tested in `ap-south-1`) |
| `<ORIGIN_KMS_KEY_ID>` / `<QUARANTINE_KMS_KEY_ID>` | Two separate symmetric KMS CMKs |
| `<GUARDRAIL_ID>` | Amazon Bedrock Guardrail identifier |
| `<API_ID>` | API Gateway HTTP API ID |
| `<CF_DIST_ID>` / `<CF_DOMAIN>` / `<OAC_ID>` | CloudFront distribution ID, domain, and OAC ID |
| `<RESPONSE_HEADERS_POLICY_ID>` | CloudFront Response Headers Policy ID |
| `<WAF_ACL_ID>` | AWS WAFv2 Web ACL ID (`us-east-1`, `CLOUDFRONT` scope) |
| `<ALERT_EMAIL>` | Email subscribed to `cloudedge-review` and `cloudedge-security` |

> **Region note:** Keep `us-east-1` for CloudFront-scoped AWS WAFv2 Web ACLs and CloudFront access-log delivery sources even when the rest of the stack lives in another region.

## Phase 1: Foundation & Edge

1. **Budget Alert:** Create a monthly AWS Budget (e.g., `cloudedge-monthly-total`) notifying `<ALERT_EMAIL>`.
2. **KMS Keys (`<REGION>`):** Create two symmetric customer-managed keys with annual rotation enabled (`configs/kms/`):
   - `cloudedge-data-key` (Origin + Staging buckets)
   - `cloudedge-quarantine-key` (Quarantine bucket, isolated)
3. **S3 Buckets (`<REGION>`, Block Public Access ON for all 4):**
   - `cloudedge-origin-<ACCOUNT_ID>` — versioning + SSE-KMS (`cloudedge-data-key`) + `configs/s3/cloudedge-origin-lifecycle.json`
   - `cloudedge-staging-<ACCOUNT_ID>` — SSE-KMS (`cloudedge-data-key`) + 1-day expiration (`configs/s3/cloudedge-staging-lifecycle.json`)
   - `cloudedge-quarantine-<ACCOUNT_ID>` — versioning + SSE-KMS (`cloudedge-quarantine-key`) + 30-day lifecycle (`configs/s3/cloudedge-quarantine-lifecycle.json`)
   - `cloudedge-logs-<ACCOUNT_ID>` — lifecycle (`configs/s3/cloudedge-logs-lifecycle.json`)
4. **WAF & CloudFront:**
   - Create WAFv2 Web ACL `cloudedge-waf-acl` in `us-east-1` (`CLOUDFRONT` scope) matching `configs/waf/cloudedge-waf-acl.json`.
   - Create CloudFront distribution with Origin Access Control (OAC) pointing to `cloudedge-origin-<ACCOUNT_ID>` (`configs/cloudfront/distribution-config.json`), default root object `index.html`, and logging to `cloudedge-logs-<ACCOUNT_ID>`.
   - Apply `policies/s3/cloudedge-logs-policy.json` to `cloudedge-logs-<ACCOUNT_ID>`.
5. **CloudTrail (`<REGION>`):** Create multi-region trail `cloudedge-audit-trail` logging to `cloudedge-logs-<ACCOUNT_ID>` with management events and write-only S3 data events for Origin and Quarantine (`configs/cloudtrail/`).

## Phase 2: AI Safety Gate Pipeline

1. **Bedrock Guardrail (`<REGION>`):** Create `cloudedge-text-guardrail` matching `configs/bedrock/guardrail-v1.json` (contact PII set to `ANONYMIZE` → `REVIEW`; secrets, payment cards, AWS keys, and sensitive ID regexes set to `BLOCK` → `REJECTED`).
2. **SQS (`<REGION>`):** Create `cloudedge-scan-dlq` (14-day retention: `1209600s`) and `cloudedge-scan-queue` (`360s` visibility, `20s` long polling, redrive `maxReceiveCount: 3` to DLQ; `configs/sqs/`). Attach `policies/sqs/cloudedge-scan-queue-policy.json` and configure S3 event notification (`policies/s3/cloudedge-staging-notification.json`) for `incoming/` on Staging.
3. **SNS (`<REGION>`):** Create `cloudedge-review` and `cloudedge-security`, subscribe `<ALERT_EMAIL>`, and confirm both emails.
4. **DynamoDB (`<REGION>`):** Create `ScanResults` (`PAY_PER_REQUEST`, PK `objectKey`, SK `createdAt`) with GSI `verdict-createdAt-index` (PK `verdict`, SK `createdAt`, projection `ALL`; `configs/dynamodb/scanresults-table.json`).
5. **IAM Roles (Global):** Create these roles using the trust and inline policies in `policies/iam/`:
   - `cloudedge-scanner-role` + `cloudedge-scanner-policy`
   - `cloudedge-review-role` + `cloudedge-review-policy`
   - `cloudedge-breakglass-role` + `cloudedge-breakglass-policy`
   - `cloudedge-upload-role` + `cloudedge-upload-api-policy`
6. **Scanner Lambda (`<REGION>`):** Deploy `lambda/scanner/lambda_function.py` as `cloudedge-scanner` (`python3.12`, `512 MB`, `60s`, env vars matching `lambda/scanner/config.json`) using `cloudedge-scanner-role`. Add SQS trigger from `cloudedge-scan-queue` with `ReportBatchItemFailures` (`lambda/scanner/sqs-event-source-mapping.json`).
7. **Origin Explicit Deny:** Apply `policies/s3/cloudedge-origin-policy.json` (`DenyInsecureTransport`, OAC read, and `DenyWritesExceptGateRoles` using `ArnNotEquals` on `aws:PrincipalArn`).

## Phase 3: Upload API, Portal & Review Workflow

1. **Staging CORS:** Apply `policies/s3/cloudedge-staging-cors.json` allowing `PUT` and `HEAD` only from `https://<CF_DOMAIN>`.
2. **Upload API Lambda (`<REGION>`):** Deploy `lambda/upload-api/lambda_function.py` as `cloudedge-upload-api` (`python3.12`, `256 MB`, `10s`, env vars matching `lambda/upload-api/config.json`) using `cloudedge-upload-role`. Note that the client uses a regional SigV4 endpoint (`s3.<REGION>.amazonaws.com`) to avoid browser CORS `307` redirects.
3. **API Gateway HTTP API (`<REGION>`):** Create `cloudedge-http-api` (`configs/apigateway/`) with Lambda integration to `cloudedge-upload-api` (payload `2.0`), routes `POST /presign` and `GET /status`, CORS locked to `https://<CF_DOMAIN>`, and `$default` stage throttling (`10 req/s`, burst `20`).
4. **Publish Web Portal via AI Gate:** Replace placeholders in `web/portal.html` and upload to `s3://cloudedge-staging-<ACCOUNT_ID>/incoming/portal.html`. Verify `APPROVED` / `PUBLISHED` and confirm `https://<CF_DOMAIN>/uploads/portal.html`.
5. **Test & Review Flow:** Run `scripts/verify_pipeline.sh` with synthetic test payloads. Promote approved `REVIEW` items with `scripts/review_promote.py` (assumes `cloudedge-review-role`, re-encrypts across KMS keys, creates a Quarantine delete marker, updates DynamoDB, invalidates CloudFront, and alerts `cloudedge-security`).

## Phase 4: Hardening & Observability

1. **Immutable Guardrail Version:** Publish a numbered version of `cloudedge-text-guardrail` (e.g., `1`) and pin `cloudedge-scanner` env var `GUARDRAIL_VERSION` to it (leaving all other env vars intact).
2. **Retention:** Confirm `cloudedge-scan-dlq` retention is `1209600s` (14 days) and set CloudWatch log group retention to `30` days for `/aws/lambda/cloudedge-scanner` and `/aws/lambda/cloudedge-upload-api`.
3. **CloudWatch Alarms (`<REGION>`):** Create the 3 alarms in `configs/monitoring/cloudwatch-alarms.json` (`cloudedge-dlq-not-empty`, `cloudedge-scanner-errors`, `cloudedge-upload-api-errors`) targeting `cloudedge-security` with `TreatMissingData: notBreaching`.
4. **TLS Bucket Policies:** Apply `policies/s3/cloudedge-staging-policy.json` and `policies/s3/cloudedge-quarantine-policy.json` (`DenyInsecureTransport`).
5. **CloudFront Security Headers:** Create Response Headers Policy from `policies/cloudfront/security-headers-policy.json` and attach it to the CloudFront default cache behavior. Re-test `portal.html` in a browser after status reaches `Deployed`.
6. **Landing Page:** Upload sanitized `web/index.html` through `incoming/index.html`, confirm `APPROVED`, then assume `cloudedge-breakglass-role` to copy `uploads/index.html` → `index.html` and invalidate `/index.html` and `/`.
