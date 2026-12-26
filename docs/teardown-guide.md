# CloudEdge Teardown Guide

Use this order when retiring the stack so dependency errors do not block deletion and recurring charges stop (typically the main fixed baseline items are **AWS WAFv2 Web ACL**, ~`$9/month`, and **2 KMS CMKs**, ~`$2/month` combined, prorated).

1. **CloudFront (`Global`):**
   - Disassociate `cloudedge-waf-acl`, disable distribution `<CF_DIST_ID>`, wait until `Status: Deployed` and `Enabled: false`, then delete the distribution.
   - Delete Response Headers Policy `cloudedge-security-headers` and OAC.
2. **AWS WAFv2 (`us-east-1`, `CLOUDFRONT` scope):** Delete `cloudedge-waf-acl`.
3. **API Gateway (`<REGION>`):** Delete HTTP API `cloudedge-http-api`.
4. **Lambda (`<REGION>`):** Delete the SQS event source mapping on `cloudedge-scanner`, then delete `cloudedge-scanner` and `cloudedge-upload-api`.
5. **CloudWatch (`<REGION>`):** Delete alarms `cloudedge-dlq-not-empty`, `cloudedge-scanner-errors`, `cloudedge-upload-api-errors`, and log groups `/aws/lambda/cloudedge-scanner` and `/aws/lambda/cloudedge-upload-api`.
6. **SQS, SNS & DynamoDB (`<REGION>`):**
   - Delete `cloudedge-scan-queue` and `cloudedge-scan-dlq`.
   - Delete SNS topics `cloudedge-review` and `cloudedge-security`.
   - Delete DynamoDB table `ScanResults`.
7. **Bedrock (`<REGION>`):** Delete Guardrail `cloudedge-text-guardrail` (versions are removed with it).
8. **CloudTrail (`<REGION>`):** Stop logging and delete `cloudedge-audit-trail`.
9. **S3 Buckets (`<REGION>`):**
   - Empty **all object versions and delete markers** in `cloudedge-origin-<ACCOUNT_ID>` (assume `cloudedge-breakglass-role` or remove the explicit deny policy first), `cloudedge-quarantine-<ACCOUNT_ID>`, `cloudedge-staging-<ACCOUNT_ID>`, and `cloudedge-logs-<ACCOUNT_ID>`.
   - Delete all 4 buckets.
10. **IAM (`Global`):** Delete inline policies and roles: `cloudedge-scanner-role`, `cloudedge-review-role`, `cloudedge-breakglass-role`, `cloudedge-upload-role`.
11. **KMS (`<REGION>`):** Schedule key deletion for `cloudedge-data-key` and `cloudedge-quarantine-key` (AWS enforces a 7–30 day waiting period before permanent removal).
12. **Optional:** Remove the SSH deploy key (`aws-cloudshell-cloudedge`) from GitHub repo settings if you no longer push from CloudShell, and remove the `cloudedge-monthly-total` budget alert if no longer needed.
