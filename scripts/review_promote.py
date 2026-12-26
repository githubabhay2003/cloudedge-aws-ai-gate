#!/usr/bin/env python3
"""Promote a REVIEW-verdict file from Quarantine to Origin via STS AssumeRole.

Required env vars:
  AWS_REGION, REVIEW_ROLE_ARN, ORIGIN_BUCKET, QUARANTINE_BUCKET,
  ORIGIN_KMS_KEY_ARN, CF_DIST_ID, SECURITY_TOPIC_ARN
Optional env var:
  SCAN_RESULTS_TABLE (default: ScanResults)
"""
import argparse
import json
import os
import time
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Key


def req_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise SystemExit(f"Missing required environment variable: {name}")
    return val


def main() -> None:
    parser = argparse.ArgumentParser(description="Promote a CloudEdge REVIEW item to Origin.")
    parser.add_argument("--object-key", required=True, help="Staging key, e.g. incoming/<id>-file.txt")
    parser.add_argument("--note", default="Approved after manual human review", help="Audit note for DynamoDB")
    parser.add_argument("--dry-run", action="store_true", help="Print planned promotion without mutating AWS")
    args = parser.parse_args()

    region = req_env("AWS_REGION")
    role_arn = req_env("REVIEW_ROLE_ARN")
    origin_bucket = req_env("ORIGIN_BUCKET")
    quarantine_bucket = req_env("QUARANTINE_BUCKET")
    origin_kms_arn = req_env("ORIGIN_KMS_KEY_ARN")
    cf_dist_id = req_env("CF_DIST_ID")
    security_topic_arn = req_env("SECURITY_TOPIC_ARN")
    table_name = os.environ.get("SCAN_RESULTS_TABLE", "ScanResults")

    sts = boto3.client("sts", region_name=region)
    creds = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="cloudedge-review-session",
    )["Credentials"]

    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
    caller_arn = session.client("sts").get_caller_identity()["Arn"]
    table = session.resource("dynamodb").Table(table_name)

    resp = table.query(
        IndexName="verdict-createdAt-index",
        KeyConditionExpression=Key("verdict").eq("REVIEW"),
        ScanIndexForward=False,
    )
    items = resp.get("Items", [])
    target = next((i for i in items if i["objectKey"] == args.object_key), None)
    if not target:
        raise SystemExit(f"Key not found in REVIEW queue: {args.object_key}")

    src_key = target["destKey"]
    filename = args.object_key.split("/", 1)[1] if "/" in args.object_key else args.object_key
    dest_key = f"uploads/{filename}"

    if args.dry_run:
        print(f"[DRY RUN] Would promote {quarantine_bucket}/{src_key} -> {origin_bucket}/{dest_key} as {caller_arn}")
        return

    s3 = session.client("s3")
    obj = s3.get_object(Bucket=quarantine_bucket, Key=src_key)
    body = obj["Body"].read()
    ctype = obj.get("ContentType") or "application/octet-stream"

    s3.put_object(
        Bucket=origin_bucket,
        Key=dest_key,
        Body=body,
        ContentType=ctype,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=origin_kms_arn,
        BucketKeyEnabled=True,
        Tagging="ScanVerdict=APPROVED&ReviewedBy=human",
    )
    s3.delete_object(Bucket=quarantine_bucket, Key=src_key)

    reviewed_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    table.update_item(
        Key={"objectKey": target["objectKey"], "createdAt": target["createdAt"]},
        UpdateExpression=(
            "SET verdict = :v, #st = :s, destBucket = :db, destKey = :dk, "
            "originalVerdict = :ov, reviewedBy = :rb, reviewedAt = :ra, reviewNote = :rn"
        ),
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues={
            ":v": "APPROVED",
            ":s": "PUBLISHED_AFTER_REVIEW",
            ":db": origin_bucket,
            ":dk": dest_key,
            ":ov": "REVIEW",
            ":rb": caller_arn,
            ":ra": reviewed_at,
            ":rn": args.note,
        },
    )

    cf = session.client("cloudfront")
    inv = cf.create_invalidation(
        DistributionId=cf_dist_id,
        InvalidationBatch={
            "Paths": {"Quantity": 1, "Items": [f"/{dest_key}"]},
            "CallerReference": f"cloudedge-review-{int(time.time())}",
        },
    )

    session.client("sns").publish(
        TopicArn=security_topic_arn,
        Subject=f"[CloudEdge REVIEW PROMOTED] {filename}",
        Message=json.dumps({
            "action": "PROMOTED_AFTER_REVIEW",
            "objectKey": target["objectKey"],
            "originKey": dest_key,
            "reviewedBy": caller_arn,
            "reviewedAt": reviewed_at,
            "invalidationId": inv["Invalidation"]["Id"],
        }, indent=2),
    )
    print(f"Promoted {dest_key} | Invalidation={inv['Invalidation']['Id']}")


if __name__ == "__main__":
    main()
