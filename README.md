# CloudEdge — Serverless AI-Gated Content Publishing on AWS

CloudEdge is a serverless content delivery and upload platform where submitted text and image files pass through an automated AI safety gate before reaching the public CloudFront origin.

Direct writes to the public origin bucket are blocked with an explicit S3 `Deny` policy, forcing uploads through a private staging bucket, SQS queue, Lambda scanner, Amazon Bedrock Guardrails (immutable version `1`), and Amazon Rekognition before approved assets become publicly readable.

> **Sanitization notice:** All exported configs, policies, and web files in this repository use placeholders (`<ACCOUNT_ID>`, `<REGION>`, `<API_ID>`, `<CF_DOMAIN>`, etc.) and contain no real account IDs, keys, or personal data. The reference deployment was built and tested in `ap-south-1` (Mumbai), with CloudFront-scoped WAFv2 in `us-east-1`.

---

## Architecture

```mermaid
flowchart LR
  User["Browser / Client"] --> CF["CloudFront + OAC\n(WAFv2 + Security Headers/CSP)"]
  CF --> Origin["S3 Origin\n(KMS: Data Key\nExplicit Deny Bypass)"]

  User -->|"POST /presign\nGET /status"| APIGW["API Gateway HTTP API\n(CORS + 10 rps / 20 burst)"]
  APIGW --> UploadAPI["Lambda: cloudedge-upload-api\n(Python 3.12, SigV4 Presign)"]
  UploadAPI -->|"Read status"| DDB[("DynamoDB\nScanResults + GSI")]
  User -->|"Presigned PUT (5 min)\n<= 5 MB"| Staging["S3 Staging\n(KMS: Data Key\n1-day lifecycle)"]

  Staging -->|"ObjectCreated (incoming/)"| SQS["SQS: cloudedge-scan-queue\n(+ 14-day DLQ)"]
  SQS --> Scanner["Lambda: cloudedge-scanner\n(Python 3.12, ReportBatchItemFailures)"]
  Scanner --> Bedrock["Amazon Bedrock Guardrails\n(Version 1, Text / PII / Secrets)"]
  Scanner --> Rekog["Amazon Rekognition\n(Image Moderation)"]
  Scanner --> DDB

  Scanner -->|"APPROVED"| Origin
  Scanner -->|"REVIEW / REJECTED"| Quarantine["S3 Quarantine\n(KMS: Quarantine Key\nVersioned, 30-day lifecycle)"]
  Scanner -->|"REVIEW"| SNSRev["SNS: cloudedge-review"]
  Scanner -->|"REJECTED"| SNSSec["SNS: cloudedge-security"]

  Reviewer["Human Reviewer\n(STS AssumeRole:\ncloudedge-review-role)"] -->|"Promote + Re-encrypt"| Origin
  Reviewer -->|"Delete marker"| Quarantine
  Reviewer -->|"Update audit record"| DDB
  Reviewer -->|"Invalidate + Audit email"| CF
  Reviewer --> SNSSec

  CW["CloudWatch Alarms\n(DLQ + Lambda Errors)"] --> SNSSec
  CT["CloudTrail (Multi-Region)\nWrite-only S3 Data Events"] --> Logs["S3 Logs Bucket"]
  CF --> Logs
```

---

## Key Controls & Stack

| Layer | Service / Resource | Configuration Highlights |
|---|---|---|
| **Edge & Delivery** | CloudFront + OAC + AWS WAFv2 (`us-east-1`) | Serves private Origin bucket over HTTPS with HSTS (`preload: false`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, and scoped CSP |
| **Upload API** | API Gateway HTTP API + `cloudedge-upload-api` | `POST /presign` and `GET /status`; strict CORS (`https://<CF_DOMAIN>`); `$default` stage throttling (`10 req/s`, burst `20`); regional SigV4 presigned `PUT` URLs (`300s` TTL, max `5 MB`) |
| **Encryption** | 2 Customer-Managed KMS Keys | `cloudedge-data-key` (Origin + Staging) and `cloudedge-quarantine-key` (Quarantine), with annual rotation enabled |
| **Storage** | 4 Private S3 Buckets | Origin (OAC read, explicit bypass `Deny`, versioning), Staging (CORS `PUT`/`HEAD`, 1-day lifecycle), Quarantine (versioned, 30-day lifecycle), Logs; `DenyInsecureTransport` on all three data buckets |
| **Async Queue** | SQS + DLQ | `360s` visibility, `20s` long polling, `maxReceiveCount: 3`, DLQ retention `14` days (`1209600s`) |
| **AI Safety Gate** | Bedrock Guardrails v1 + Rekognition | Contact PII (`NAME`, `EMAIL`, `PHONE`, `ADDRESS`) anonymized → `REVIEW`; secrets, payment cards, AWS keys, and sensitive ID patterns blocked → `REJECTED`; image moderation for `.jpg`, `.jpeg`, `.png` |
| **Audit & Queue Data** | DynamoDB `ScanResults` + CloudTrail | `PAY_PER_REQUEST`, PK `objectKey`, SK `createdAt`, GSI `verdict-createdAt-index` (`ALL`); multi-region CloudTrail with write-only S3 data events on Origin and Quarantine |
| **Observability** | CloudWatch Logs + 3 Alarms + SNS | `30`-day Lambda log retention; alarms (`cloudedge-dlq-not-empty`, `cloudedge-scanner-errors`, `cloudedge-upload-api-errors`) routed to `cloudedge-security` with `TreatMissingData: notBreaching` |
| **IAM** | 4 Least-Privilege Roles | `cloudedge-scanner-role`, `cloudedge-review-role`, `cloudedge-breakglass-role`, `cloudedge-upload-role` |

---

## Repository Structure

```text
cloudedge-aws-ai-gate/
├── configs/                 # Sanitized live exports (API GW, Bedrock v1, CloudFront, CloudTrail,
│                            #   DynamoDB, KMS metadata, CloudWatch, S3 lifecycle/versioning, SQS, WAF)
├── docs/
│   ├── setup-guide.md       # Phases 1–4 step-by-step deployment walkthrough
│   └── teardown-guide.md    # Dependency-safe cleanup checklist
├── lambda/
│   ├── scanner/             # cloudedge-scanner (Python 3.12) + config & SQS event source mapping
│   └── upload-api/          # cloudedge-upload-api (Python 3.12) + config
├── policies/
│   ├── cloudfront/          # Response headers & CSP policy
│   ├── iam/                 # Trust and inline policies for all 4 roles
│   ├── s3/                  # Bucket policies, staging CORS, S3->SQS event notification
│   └── sqs/                 # Scan queue resource policy
├── scripts/
│   ├── verify_pipeline.sh   # End-to-end synthetic tests (bypass deny, .exe block, APPROVED/REVIEW/REJECTED)
│   └── review_promote.py    # STS AssumeRole helper to promote REVIEW items from Quarantine to Origin
├── web/
│   ├── index.html           # Landing page (published through the AI gate before root promotion)
│   └── portal.html          # Browser upload portal using /presign, direct S3 PUT, and /status polling
└── LICENSE                  # MIT
```

---

## Engineering Decisions & Lessons Learned

* **Immutable Guardrail pinning:** `cloudedge-scanner` points to numbered Bedrock Guardrail version `1` rather than `DRAFT`, so later console edits do not silently change live scanning behavior.
* **`ArnNotEquals` on `aws:PrincipalArn` for Origin bypass protection:** The Origin bucket policy restricts direct writes while still allowing STS assumed sessions (`cloudedge-review-role`, `cloudedge-breakglass-role`) and `cloudedge-scanner-role` cleanly without relying on `NotPrincipal` edge cases.
* **Regional SigV4 endpoint for presigned uploads:** `cloudedge-upload-api` explicitly configures `https://s3.<REGION>.amazonaws.com` with virtual-hosted addressing and SigV4 to avoid browser CORS failures caused by `307` redirects on newly created buckets.
* **Server-signed `Content-Type` header:** Because presigned `PUT` URLs sign `Content-Type`, `web/portal.html` forwards the exact `requiredHeaders["Content-Type"]` returned by `/presign` rather than trusting `file.type` from the browser.
* **Self-gated web assets:** Both `portal.html` and the refreshed `index.html` were scanned through `incoming/` and verified `APPROVED` before going live (`index.html` was then promoted to root via `cloudedge-breakglass-role`).
* **CSP tradeoff:** The CloudFront CSP scopes `connect-src` to `'self'`, API Gateway, and the Staging bucket and sets `frame-ancestors 'none'`, while keeping `'unsafe-inline'` so the single-file `portal.html` works as-is. Moving JS/CSS into external files allows removing `'unsafe-inline'`.
* **Quarantine versioning & delete markers:** Promoting a `REVIEW` item removes the active key from Quarantine via a delete marker while preserving the underlying version until the 30-day lifecycle rule expires it.

---

## Verified End-to-End Checks

In the reference deployment (`ap-south-1`), the following flows were tested and verified:

* **Direct Origin bypass:** Standard IAM write directly to the Origin bucket returned `AccessDenied`.
* **Extension filtering:** Requesting a presigned URL for `.exe` returned `HTTP 400` from `/presign` (and the scanner keeps extension checks as defense-in-depth).
* **Clean text & web assets (`APPROVED`):** Synthetic `.txt`, `.html`, `portal.html`, and `index.html` uploads passed Bedrock Guardrails v1, published to `uploads/`, and returned `HTTP/2 200` via CloudFront.
* **Contact PII (`REVIEW`):** Synthetic contact PII routed to `review/` under the isolated Quarantine KMS key, logged `PENDING_REVIEW` in DynamoDB, and triggered the `cloudedge-review` SNS email.
* **Secrets & IDs (`REJECTED`):** Synthetic AWS access key and PAN-pattern payloads were blocked to `rejected/`, excluded `publicUrl` from `/status`, and triggered the `cloudedge-security` SNS email.
* **Manual review promotion:** Running STS `AssumeRole` with `cloudedge-review-role` queried `verdict-createdAt-index`, re-encrypted from Quarantine to Origin, created a Quarantine delete marker, preserved `originalVerdict: "REVIEW"` in DynamoDB, invalidated CloudFront, and sent an audit alert to `cloudedge-security`.
* **Edge hardening & monitoring:** `DenyInsecureTransport` active on all three data buckets, CloudFront security headers verified live alongside browser uploads on `portal.html`, and all three CloudWatch alarms reporting `OK`.

---

## Getting Started

1. Follow **[`docs/setup-guide.md`](docs/setup-guide.md)** to deploy Phases 1–4 using the configs and policies in this repo (replace every placeholder listed at the top of that guide).
2. Run the automated verification suite with synthetic test payloads:

```bash
export AWS_REGION="ap-south-1"
export API_ENDPOINT="https://<API_ID>.execute-api.<REGION>.amazonaws.com"
export ORIGIN_BUCKET="cloudedge-origin-<ACCOUNT_ID>"
export CF_ORIGIN="https://<CF_DOMAIN>"

./scripts/verify_pipeline.sh
```

3. Promote a reviewed item from Quarantine to Origin (use `--dry-run` first):

```bash
export AWS_REGION="ap-south-1"
export REVIEW_ROLE_ARN="arn:aws:iam::<ACCOUNT_ID>:role/cloudedge-review-role"
export ORIGIN_BUCKET="cloudedge-origin-<ACCOUNT_ID>"
export QUARANTINE_BUCKET="cloudedge-quarantine-<ACCOUNT_ID>"
export ORIGIN_KMS_KEY_ARN="arn:aws:kms:<REGION>:<ACCOUNT_ID>:key/<ORIGIN_KMS_KEY_ID>"
export CF_DIST_ID="<CF_DIST_ID>"
export SECURITY_TOPIC_ARN="arn:aws:sns:<REGION>:<ACCOUNT_ID>:cloudedge-security"

python3 scripts/review_promote.py \
  --object-key "incoming/<id>-example.txt" \
  --note "Approved after manual review" \
  --dry-run
```

4. When finished, follow **[`docs/teardown-guide.md`](docs/teardown-guide.md)** to remove resources in dependency order.

---

## Approximate Cost Baseline

At idle or low portfolio-demo traffic, most serverless services (Lambda, API Gateway HTTP API, SQS, DynamoDB on-demand, SNS, CloudWatch alarms, S3 storage) generally stay near `$0`/month within typical free-tier allowances. The main fixed recurring items (prorated) are roughly:

* **AWS WAFv2 Web ACL + rules:** `~$9/month`
* **2 KMS Customer-Managed Keys:** `~$2/month` combined

Actual billing depends on region, request volume, Bedrock/Rekognition usage, and CloudTrail data events.

---

## Planned Production Upgrades

If extending CloudEdge for multi-tenant production use:

1. **API authentication:** Attach a JWT authorizer (e.g., Amazon Cognito) to `cloudedge-http-api` so callers cannot spend Bedrock/Rekognition quota anonymously.
2. **Enforce MFA on privileged roles:** Add an `aws:MultiFactorAuthPresent: "true"` condition to the trust policies of `cloudedge-review-role` and `cloudedge-breakglass-role`.
3. **Tighter CSP & content isolation:** Externalize JS/CSS from `portal.html` to drop `'unsafe-inline'`, and serve user-uploaded `.html`/`.svg` files from a separate sandbox domain.
4. **Automated CI/CD:** Port the exported JSON configs and Lambda code to Terraform or AWS CDK for repeatable multi-environment deployments.

---

## License

Released under the [MIT License](LICENSE).
