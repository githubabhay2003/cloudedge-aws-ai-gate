import base64
import json
import logging
import mimetypes
import os
import re
import uuid
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REGION = os.environ.get("AWS_REGION", "<REGION>")
STAGING_BUCKET = os.environ["STAGING_BUCKET"]
RESULTS_TABLE = os.environ["RESULTS_TABLE"]
ALLOWED_ORIGIN = os.environ["ALLOWED_ORIGIN"]
CLOUDFRONT_BASE_URL = os.environ["CLOUDFRONT_BASE_URL"].rstrip("/")
PRESIGN_EXPIRY_SECONDS = int(os.environ.get("PRESIGN_EXPIRY_SECONDS", "300"))
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))

TEXT_EXTENSIONS = {
    ".html", ".htm", ".txt", ".md", ".css", ".js", ".json", ".xml", ".csv", ".svg"
}
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
ALLOWED_EXTENSIONS = TEXT_EXTENSIONS | IMAGE_EXTENSIONS

# Regional virtual-hosted SigV4 endpoint avoids 307 redirects during browser CORS preflight
s3 = boto3.client(
    "s3",
    region_name=REGION,
    endpoint_url=f"https://s3.{REGION}.amazonaws.com",
    config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}),
)
dynamodb = boto3.resource("dynamodb", region_name=REGION)
table = dynamodb.Table(RESULTS_TABLE)


def _json_default(obj):
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def response(status_code, body=None):
    headers = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
    }
    if body is None:
        return {"statusCode": status_code, "headers": headers, "body": ""}
    return {
        "statusCode": status_code,
        "headers": headers,
        "body": json.dumps(body, default=_json_default),
    }


def sanitize_filename(raw_name):
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError("filename is required.")
    name = raw_name.strip()
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError("filename must not contain path separators or traversal.")
    name = name.lstrip(".")
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
    base, ext = os.path.splitext(clean)
    ext = ext.lower()
    if not base or not ext:
        raise ValueError("filename must include a valid base name and extension.")
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(
            f"Disallowed file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}"
        )
    max_base_len = 80 - len(ext)
    return f"{base[:max_base_len]}{ext}"


def parse_json_body(event):
    raw_body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")
    if not raw_body.strip():
        raise ValueError("Request body is required.")
    data = json.loads(raw_body)
    if not isinstance(data, dict):
        raise ValueError("Request body must be a JSON object.")
    return data


def handle_presign(event):
    try:
        data = parse_json_body(event)
        safe_name = sanitize_filename(data.get("filename"))
        size_bytes = data.get("sizeBytes")
        if size_bytes is not None:
            if isinstance(size_bytes, bool) or not isinstance(size_bytes, int):
                raise ValueError("sizeBytes must be an integer.")
            if size_bytes < 1 or size_bytes > MAX_UPLOAD_BYTES:
                raise ValueError(
                    f"sizeBytes must be between 1 and {MAX_UPLOAD_BYTES} bytes."
                )
    except (ValueError, json.JSONDecodeError) as exc:
        return response(400, {"error": str(exc)})

    object_key = f"incoming/{uuid.uuid4().hex[:8]}-{safe_name}"
    content_type = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"

    # Bucket default SSE-KMS (cloudedge-data-key) applies automatically on PutObject
    upload_url = s3.generate_presigned_url(
        ClientMethod="put_object",
        Params={
            "Bucket": STAGING_BUCKET,
            "Key": object_key,
            "ContentType": content_type,
        },
        ExpiresIn=PRESIGN_EXPIRY_SECONDS,
        HttpMethod="PUT",
    )

    logger.info("Issued presigned PUT key=%s contentType=%s", object_key, content_type)
    return response(
        200,
        {
            "objectKey": object_key,
            "uploadUrl": upload_url,
            "expiresIn": PRESIGN_EXPIRY_SECONDS,
            "requiredHeaders": {"Content-Type": content_type},
        },
    )


def handle_status(event):
    qs = event.get("queryStringParameters") or {}
    key = (qs.get("key") or "").strip()
    if not key or not key.startswith("incoming/") or ".." in key or len(key) > 256:
        return response(400, {"error": "Valid 'key' query param starting with 'incoming/' is required."})

    result = table.query(
        KeyConditionExpression=Key("objectKey").eq(key),
        ScanIndexForward=False,
        Limit=1,
    )
    items = result.get("Items") or []
    if not items:
        return response(
            200,
            {
                "objectKey": key,
                "status": "PENDING_SCAN",
                "verdict": None,
                "message": "File is queued or scan is still in progress.",
            },
        )

    item = items[0]
    payload = {
        "objectKey": item["objectKey"],
        "status": item.get("status"),
        "verdict": item.get("verdict"),
        "createdAt": item.get("createdAt"),
        "fileCategory": item.get("fileCategory"),
        "scannerEngine": item.get("scannerEngine"),
        "fileSizeBytes": item.get("fileSizeBytes"),
        "findings": item.get("findings") or [],
    }
    dest_key = item.get("destKey", "")
    if item.get("verdict") == "APPROVED" and dest_key.startswith("uploads/"):
        payload["publicUrl"] = f"{CLOUDFRONT_BASE_URL}/{dest_key}"

    return response(200, payload)


def lambda_handler(event, context):
    http_ctx = (event.get("requestContext") or {}).get("http") or {}
    method = (http_ctx.get("method") or event.get("httpMethod") or "").upper()
    path = (event.get("rawPath") or event.get("path") or "").rstrip("/")

    try:
        if method == "OPTIONS":
            return response(204)
        if method == "POST" and path.endswith("/presign"):
            return handle_presign(event)
        if method == "GET" and path.endswith("/status"):
            return handle_status(event)
        return response(404, {"error": "Not found"})
    except Exception:
        logger.exception("Unhandled error method=%s path=%s", method, path)
        return response(500, {"error": "Internal server error"})
