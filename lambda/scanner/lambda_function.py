import hashlib
import json
import logging
import mimetypes
import os
import posixpath
import urllib.parse
from datetime import datetime, timezone
from decimal import Decimal
from html.parser import HTMLParser

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REGION = os.environ.get("AWS_REGION", "<REGION>")
STAGING_BUCKET = os.environ["STAGING_BUCKET"]
ORIGIN_BUCKET = os.environ["ORIGIN_BUCKET"]
QUARANTINE_BUCKET = os.environ["QUARANTINE_BUCKET"]
ORIGIN_KMS_KEY_ARN = os.environ["ORIGIN_KMS_KEY_ARN"]
QUARANTINE_KMS_KEY_ARN = os.environ["QUARANTINE_KMS_KEY_ARN"]
RESULTS_TABLE = os.environ["RESULTS_TABLE"]
REVIEW_TOPIC_ARN = os.environ["REVIEW_TOPIC_ARN"]
SECURITY_TOPIC_ARN = os.environ["SECURITY_TOPIC_ARN"]
GUARDRAIL_ID = os.environ["GUARDRAIL_ID"]
GUARDRAIL_VERSION = os.environ.get("GUARDRAIL_VERSION", "DRAFT")

TEXT_EXTENSIONS = {
    ".html", ".htm", ".txt", ".md", ".css", ".js", ".json", ".xml", ".csv", ".svg"
}
HTML_LIKE_EXTENSIONS = {".html", ".htm", ".xml", ".svg"}
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_TEXT_CHARS = 50000
CHUNK_SIZE = 4000
CHUNK_OVERLAP = 100

s3 = boto3.client("s3", region_name=REGION)
bedrock_runtime = boto3.client("bedrock-runtime", region_name=REGION)
rekognition = boto3.client("rekognition", region_name=REGION)
sns = boto3.client("sns", region_name=REGION)
dynamodb = boto3.resource("dynamodb", region_name=REGION)
table = dynamodb.Table(RESULTS_TABLE)


class HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        for attr_name, attr_val in attrs:
            if attr_val and attr_name.lower() in (
                "alt", "title", "value", "href", "placeholder", "content"
            ):
                self.parts.append(str(attr_val))

    def handle_data(self, data):
        if data and data.strip():
            self.parts.append(data)

    def handle_comment(self, data):
        if data and data.strip():
            self.parts.append(data)

    def get_text(self):
        return "\n".join(self.parts)


def sanitize_rel_key(src_key):
    rel = src_key[len("incoming/"):] if src_key.startswith("incoming/") else src_key
    rel = rel.lstrip("/")
    rel = posixpath.normpath(rel)
    if not rel or rel == "." or rel.startswith(".."):
        raise ValueError(f"Unsafe object key: {src_key}")
    return rel


def extract_text(body, ext):
    raw = body.decode("utf-8", errors="replace")
    if ext in HTML_LIKE_EXTENSIONS:
        parser = HTMLTextExtractor()
        parser.feed(raw)
        parser.close()
        return parser.get_text()
    return raw


def chunk_text(text):
    truncated = len(text) > MAX_TEXT_CHARS
    limited = text[:MAX_TEXT_CHARS]
    if len(limited) <= CHUNK_SIZE:
        return [limited], truncated

    chunks = []
    start = 0
    step = CHUNK_SIZE - CHUNK_OVERLAP
    while start < len(limited):
        chunks.append(limited[start:start + CHUNK_SIZE])
        start += step
    return chunks, truncated


def scan_text(text):
    if not text or not text.strip():
        return "APPROVED", []

    chunks, truncated = chunk_text(text)
    verdict = "APPROVED"
    seen = set()
    findings = []

    def add_finding(source, label, action):
        nonlocal verdict
        key = (source, label, action)
        if key not in seen:
            seen.add(key)
            findings.append({"source": source, "label": label, "action": action})
        if action == "BLOCKED":
            verdict = "REJECTED"
        elif action == "ANONYMIZED" and verdict != "REJECTED":
            verdict = "REVIEW"

    for chunk in chunks:
        if not chunk.strip():
            continue
        resp = bedrock_runtime.apply_guardrail(
            guardrailIdentifier=GUARDRAIL_ID,
            guardrailVersion=GUARDRAIL_VERSION,
            source="INPUT",
            content=[{"text": {"text": chunk}}],
        )
        matched_any = False
        for assessment in resp.get("assessments") or []:
            sip = assessment.get("sensitiveInformationPolicy") or {}
            for ent in sip.get("piiEntities") or []:
                matched_any = True
                add_finding("BEDROCK_PII", ent.get("type", "UNKNOWN"), ent.get("action", "BLOCKED"))
            for rx in sip.get("regexes") or []:
                matched_any = True
                add_finding("BEDROCK_REGEX", rx.get("name", "UNKNOWN"), rx.get("action", "BLOCKED"))

        if resp.get("action") == "GUARDRAIL_INTERVENED" and not matched_any:
            add_finding("BEDROCK", "INTERVENED", "BLOCKED")

    if truncated:
        add_finding("SYSTEM", "TEXT_TRUNCATED", "ANONYMIZED")

    return verdict, findings


def scan_image(body):
    if len(body) > MAX_IMAGE_BYTES:
        return "REVIEW", [{"source": "SYSTEM", "label": "IMAGE_EXCEEDS_5MB", "action": "ANONYMIZED"}]

    resp = rekognition.detect_moderation_labels(
        Image={"Bytes": body},
        MinConfidence=50.0,
    )
    verdict = "APPROVED"
    findings = []
    for lbl in resp.get("ModerationLabels") or []:
        conf = Decimal(str(round(float(lbl.get("Confidence", 0.0)), 2)))
        action = "BLOCKED" if conf >= Decimal("80") else "ANONYMIZED"
        findings.append({
            "source": "REKOGNITION",
            "label": lbl.get("Name", "UNKNOWN"),
            "action": action,
            "confidence": conf,
        })
        if action == "BLOCKED":
            verdict = "REJECTED"
        elif verdict != "REJECTED":
            verdict = "REVIEW"

    return verdict, findings


def publish_alert(verdict, src_key, rel_key, dest_bucket, dest_key, file_category, engine, created_at, findings):
    topic_arn = REVIEW_TOPIC_ARN if verdict == "REVIEW" else SECURITY_TOPIC_ARN
    subject = f"[CloudEdge {verdict}] {rel_key[:60]}"
    payload = {
        "verdict": verdict,
        "objectKey": src_key,
        "destBucket": dest_bucket,
        "destKey": dest_key,
        "fileCategory": file_category,
        "scannerEngine": engine,
        "createdAt": created_at,
        "findings": findings,
    }
    sns.publish(
        TopicArn=topic_arn,
        Subject=subject,
        Message=json.dumps(payload, default=str, indent=2),
    )


def process_object(src_key):
    try:
        obj = s3.get_object(Bucket=STAGING_BUCKET, Key=src_key)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("NoSuchKey", "404"):
            logger.warning("Object missing from staging (already processed), skipping key=%s", src_key)
            return
        raise

    body = obj["Body"].read()
    size_bytes = len(body)
    sha256_hex = hashlib.sha256(body).hexdigest()
    rel_key = sanitize_rel_key(src_key)
    ext = os.path.splitext(rel_key)[1].lower()
    content_type = mimetypes.guess_type(rel_key)[0] or "application/octet-stream"

    if ext in TEXT_EXTENSIONS:
        text = extract_text(body, ext)
        verdict, findings = scan_text(text)
        file_category = "TEXT"
        engine = "bedrock-guardrail"
    elif ext in IMAGE_EXTENSIONS:
        verdict, findings = scan_image(body)
        file_category = "IMAGE"
        engine = "rekognition"
    else:
        verdict = "REJECTED"
        findings = [{"source": "SYSTEM", "label": "DISALLOWED_FILE_TYPE", "action": "BLOCKED"}]
        file_category = "DISALLOWED"
        engine = "extension-filter"

    if verdict == "APPROVED":
        dest_bucket = ORIGIN_BUCKET
        dest_key = f"uploads/{rel_key}"
        kms_key_arn = ORIGIN_KMS_KEY_ARN
        status = "PUBLISHED"
    elif verdict == "REVIEW":
        dest_bucket = QUARANTINE_BUCKET
        dest_key = f"review/{rel_key}"
        kms_key_arn = QUARANTINE_KMS_KEY_ARN
        status = "PENDING_REVIEW"
    else:
        dest_bucket = QUARANTINE_BUCKET
        dest_key = f"rejected/{rel_key}"
        kms_key_arn = QUARANTINE_KMS_KEY_ARN
        status = "BLOCKED"

    s3.put_object(
        Bucket=dest_bucket,
        Key=dest_key,
        Body=body,
        ContentType=content_type,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=kms_key_arn,
        BucketKeyEnabled=True,
        Tagging=f"ScanVerdict={verdict}&ScanId={sha256_hex[:16]}",
    )

    created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    table.put_item(
        Item={
            "objectKey": src_key,
            "createdAt": created_at,
            "verdict": verdict,
            "destBucket": dest_bucket,
            "destKey": dest_key,
            "fileSizeBytes": size_bytes,
            "sha256": sha256_hex,
            "contentType": content_type,
            "fileCategory": file_category,
            "scannerEngine": engine,
            "status": status,
            "findings": findings,
        }
    )

    if verdict in ("REVIEW", "REJECTED"):
        publish_alert(verdict, src_key, rel_key, dest_bucket, dest_key, file_category, engine, created_at, findings)

    s3.delete_object(Bucket=STAGING_BUCKET, Key=src_key)
    logger.info("Processed key=%s verdict=%s dest=%s/%s", src_key, verdict, dest_bucket, dest_key)


def lambda_handler(event, context):
    failures = []
    for record in event.get("Records", []):
        msg_id = record.get("messageId")
        try:
            body = json.loads(record["body"])
            if body.get("Event") == "s3:TestEvent" or "Records" not in body:
                logger.info("Skipping non-object S3 event (e.g. TestEvent).")
                continue
            for s3_rec in body["Records"]:
                bucket = s3_rec["s3"]["bucket"]["name"]
                raw_key = s3_rec["s3"]["object"]["key"]
                src_key = urllib.parse.unquote_plus(raw_key)
                if bucket != STAGING_BUCKET:
                    logger.warning("Unexpected bucket=%s, skipping.", bucket)
                    continue
                if not src_key.startswith("incoming/") or src_key.endswith("/"):
                    logger.info("Skipping non-file key=%s", src_key)
                    continue
                process_object(src_key)
        except Exception:
            logger.exception("Failed processing SQS messageId=%s", msg_id)
            if msg_id:
                failures.append({"itemIdentifier": msg_id})
    return {"batchItemFailures": failures}
