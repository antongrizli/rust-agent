//! Zero-code semantic enrichment for popular HTTP/gRPC Rust clients:
//! `aws-sdk-rust` (S3, DynamoDB, SQS, SNS, etc.), `clickhouse-rs`,
//! `elasticsearch` / `opensearch`, and `qdrant-client`.
//!
//! Runs strictly on `CLIENT` HTTP spans (and gRPC spans for Qdrant) using only
//! non-sensitive metadata already parsed from request headers/paths.
use crate::http1::HttpMeta;
use serde_json::{Value, json};

pub(crate) struct SemanticEnrichment {
    pub span_name: Option<String>,
    pub kind_override: Option<&'static str>,
    pub attrs: Vec<(&'static str, Value)>,
}

/// Percent-decodes ASCII/UTF-8 percent-encoded strings (`%20`, `+` when `plus_as_space`)
/// with a strict output byte cap.
pub(crate) fn percent_decode(s: &str, plus_as_space: bool, max_bytes: usize) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len().min(max_bytes));
    let mut i = 0;
    while i < b.len() && out.len() < max_bytes {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        } else if plus_as_space && b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sanitizes SQL query text by replacing single-quoted strings and numeric literals
/// with `?`, collapsing whitespace, and capping length to 256 bytes.
pub(crate) fn sanitize_sql_preview(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(256));
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut last_ws = true;
    while i < bytes.len() && out.len() < 256 {
        let c = bytes[i];
        if c == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push('?');
            last_ws = false;
            continue;
        }
        if c.is_ascii_digit() {
            let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_ident {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                out.push('?');
                last_ws = false;
                continue;
            }
        }
        if c.is_ascii_whitespace() {
            if !last_ws {
                out.push(' ');
                last_ws = true;
            }
            i += 1;
            continue;
        }
        out.push(c as char);
        last_ws = false;
        i += 1;
    }
    out.trim_end().to_owned()
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case(key)
        {
            return Some(v);
        }
    }
    None
}

fn canonical_aws_service(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "dynamodb" => "DynamoDB".into(),
        "s3" => "S3".into(),
        "sqs" => "SQS".into(),
        "sns" => "SNS".into(),
        "kms" => "KMS".into(),
        "sts" => "STS".into(),
        "lambda" => "Lambda".into(),
        "secretsmanager" => "SecretsManager".into(),
        "ssm" => "SSM".into(),
        "events" => "EventBridge".into(),
        "kinesis" => "Kinesis".into(),
        "firehose" => "Firehose".into(),
        other => other.to_owned(),
    }
}

/// Parses `service.region.amazonaws.com` or `<bucket>.s3[.<region>].amazonaws.com`.
fn parse_aws_host(host: &str) -> Option<(Option<String>, String, Option<String>)> {
    let host_no_port = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    let prefix = host_no_port.strip_suffix(".amazonaws.com")?;
    let labels: Vec<&str> = prefix.split('.').collect();
    // Virtual-hosted S3: <bucket>.s3.<region> or <bucket>.s3
    if labels.len() >= 2 && labels[1] == "s3" {
        let bucket = labels[0].to_owned();
        let region = labels.get(2).map(|r| (*r).to_owned());
        return Some((Some(bucket), "s3".into(), region));
    }
    // Path-style S3 or standard service: <service>.<region>
    if labels.len() >= 2 {
        return Some((None, labels[0].to_owned(), Some(labels[1].to_owned())));
    }
    if labels.len() == 1 && !labels[0].is_empty() {
        return Some((None, labels[0].to_owned(), None));
    }
    None
}

fn infer_s3_operation(method: &str, path: &str, query: Option<&str>, has_host_bucket: bool) -> (&'static str, Option<String>) {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let (bucket, has_key) = if has_host_bucket {
        (None, !segments.is_empty())
    } else {
        (segments.first().map(|s| (*s).to_owned()), segments.len() >= 2)
    };
    let q = query.unwrap_or("");
    let op = match method {
        "GET" => {
            if has_key {
                "GetObject"
            } else if q.contains("list-type=2") {
                "ListObjectsV2"
            } else {
                "ListObjects"
            }
        }
        "HEAD" => {
            if has_key { "HeadObject" } else { "HeadBucket" }
        }
        "PUT" => {
            if has_key {
                if q.contains("partNumber=") { "UploadPart" } else { "PutObject" }
            } else {
                "CreateBucket"
            }
        }
        "DELETE" => {
            if has_key { "DeleteObject" } else { "DeleteBucket" }
        }
        "POST" => {
            if q.contains("uploads") {
                "CreateMultipartUpload"
            } else if q.contains("uploadId=") {
                "CompleteMultipartUpload"
            } else if q.contains("delete") {
                "DeleteObjects"
            } else {
                "PostObject"
            }
        }
        _ => "Request",
    };
    (op, bucket)
}

fn classify_aws(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    let host_parsed = meta.host.as_deref().and_then(parse_aws_host);
    if meta.aws_sigv4.is_none() && meta.amz_target.is_none() && host_parsed.is_none() {
        return None;
    }

    let (sig_region, sig_service) = match &meta.aws_sigv4 {
        Some((r, s)) => (Some(r.clone()), Some(s.clone())),
        None => (None, None),
    };
    let (host_bucket, host_svc, host_region) = match host_parsed {
        Some((b, s, r)) => (b, Some(s), r),
        None => (None, None, None),
    };

    let (target_svc, target_method) = match meta.amz_target.as_deref().and_then(|t| t.split_once('.')) {
        Some((svc_part, meth_part)) => {
            // e.g. "DynamoDB_20120810" -> "DynamoDB", "AmazonSQS" -> "SQS"
            let clean = svc_part.split('_').next().unwrap_or(svc_part);
            let clean = clean.strip_prefix("Amazon").unwrap_or(clean);
            (Some(clean.to_owned()), Some(meth_part.to_owned()))
        }
        None => (None, None),
    };

    let raw_svc = sig_service
        .or(host_svc)
        .or(target_svc.clone())
        .unwrap_or_else(|| "aws".into());
    let service = canonical_aws_service(&raw_svc);
    let region = sig_region.or(host_region);

    let mut attrs = vec![
        ("cloud.provider", json!("aws")),
        ("rpc.system", json!("aws-api")),
        ("rpc.service", json!(service)),
    ];
    if let Some(r) = region {
        attrs.push(("cloud.region", json!(r)));
    }

    let mut kind_override = None;
    let aws_method = if service == "S3" {
        let (op, path_bucket) = infer_s3_operation(method, path, meta.query.as_deref(), host_bucket.is_some());
        if let Some(bucket) = host_bucket.or(path_bucket) {
            attrs.push(("aws.s3.bucket", json!(bucket)));
        }
        Some(op.to_owned())
    } else if let Some(m) = target_method {
        Some(m)
    } else if let Some(act) = meta
        .query
        .as_deref()
        .and_then(|q| query_param(q, "Action"))
        .or_else(|| meta.body_preview.as_deref().and_then(|b| query_param(b, "Action")))
    {
        Some(percent_decode(act, true, 64))
    } else {
        None
    };

    if service == "SQS" {
        attrs.push(("messaging.system", json!("aws_sqs")));
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        if let Some(qname) = segs.last() {
            attrs.push(("messaging.destination.name", json!(qname)));
        }
        if let Some(m) = aws_method.as_deref() {
            match m {
                "SendMessage" | "SendMessageBatch" => {
                    attrs.push(("messaging.operation.name", json!("send")));
                    kind_override = Some("PRODUCER");
                }
                "ReceiveMessage" => {
                    attrs.push(("messaging.operation.name", json!("receive")));
                    kind_override = Some("CONSUMER");
                }
                "DeleteMessage" | "DeleteMessageBatch" => {
                    attrs.push(("messaging.operation.name", json!("settle")));
                }
                _ => {}
            }
        }
    } else if service == "SNS" {
        attrs.push(("messaging.system", json!("aws_sns")));
        if matches!(aws_method.as_deref(), Some("Publish" | "PublishBatch")) {
            attrs.push(("messaging.operation.name", json!("publish")));
            kind_override = Some("PRODUCER");
        }
    }

    let span_name = match aws_method {
        Some(m) => {
            attrs.push(("rpc.method", json!(m)));
            Some(format!("{service}.{m}"))
        }
        None => Some(format!("{service}.{method}")),
    };

    Some(SemanticEnrichment { span_name, kind_override, attrs })
}

fn classify_clickhouse(meta: &HttpMeta) -> Option<SemanticEnrichment> {
    let ua_is_ch = meta
        .user_agent
        .as_deref()
        .is_some_and(|u| u.to_ascii_lowercase().contains("clickhouse"));
    if !meta.has_clickhouse_hdr && !ua_is_ch {
        return None;
    }

    let mut attrs = vec![("db.system", json!("clickhouse"))];
    let db = meta.clickhouse_db.clone().or_else(|| {
        meta.query
            .as_deref()
            .and_then(|q| query_param(q, "database"))
            .map(|v| percent_decode(v, true, 128))
    });
    if let Some(ns) = &db {
        attrs.push(("db.namespace", json!(ns)));
    }
    if let Some(fmt) = &meta.clickhouse_format {
        attrs.push(("db.clickhouse.format", json!(fmt)));
    }

    let raw_sql = meta
        .query
        .as_deref()
        .and_then(|q| query_param(q, "query"))
        .map(|v| percent_decode(v, true, 512))
        .or_else(|| meta.body_preview.clone());

    let mut op: Option<String> = None;
    if let Some(sql) = raw_sql {
        let sanitized = sanitize_sql_preview(&sql);
        if !sanitized.is_empty() {
            let verb = sanitized
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            if matches!(
                verb.as_str(),
                "SELECT" | "INSERT" | "CREATE" | "ALTER" | "DROP" | "SHOW" | "SYSTEM" | "OPTIMIZE" | "TRUNCATE" | "WITH" | "EXPLAIN" | "DESCRIBE"
            ) {
                op = Some(verb.clone());
                attrs.push(("db.operation.name", json!(verb)));
            }
            attrs.push(("db.query.text", json!(sanitized)));
        }
    }

    let span_name = match (&op, &db) {
        (Some(o), Some(d)) => Some(format!("{o} {d}")),
        (Some(o), None) => Some(format!("{o} clickhouse")),
        (None, Some(d)) => Some(format!("clickhouse {d}")),
        (None, None) => Some("clickhouse".into()),
    };

    Some(SemanticEnrichment { span_name, kind_override: None, attrs })
}

fn classify_es_opensearch(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    let ua_lower = meta.user_agent.as_deref().map(|u| u.to_ascii_lowercase());
    let ua_es = ua_lower.as_deref().is_some_and(|u| u.contains("elasticsearch"));
    let ua_os = ua_lower.as_deref().is_some_and(|u| u.contains("opensearch"));

    let segs: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let es_ops = [
        "_search", "_msearch", "_bulk", "_doc", "_create", "_update",
        "_update_by_query", "_delete_by_query", "_count", "_mapping",
        "_settings", "_refresh", "_analyze", "_cat", "_cluster", "_nodes",
    ];
    let matched_op = segs.iter().find(|s| es_ops.contains(*s)).copied();

    if !ua_es && !ua_os && matched_op.is_none() {
        return None;
    }

    let system = if ua_os { "opensearch" } else { "elasticsearch" };
    let mut attrs = vec![("db.system", json!(system))];
    let index = segs.first().copied().filter(|s| !s.starts_with('_'));
    if let Some(idx) = index {
        attrs.push(("db.collection.name", json!(idx)));
    }
    let op = matched_op.unwrap_or(method);
    attrs.push(("db.operation.name", json!(op)));

    let span_name = match index {
        Some(idx) => Some(format!("{system} {op} {idx}")),
        None => Some(format!("{system} {op}")),
    };
    Some(SemanticEnrichment { span_name, kind_override: None, attrs })
}

fn classify_qdrant_http(method: &str, path: &str) -> Option<SemanticEnrichment> {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    if segs.first().copied() != Some("collections") {
        return None;
    }
    let collection = segs.get(1).copied()?;
    let op = match segs.get(2).copied() {
        Some("points") => match segs.get(3).copied() {
            Some(sub) => sub, // search, query, scroll, recommend, delete, count, payload, batch
            None => match method {
                "PUT" => "upsert",
                "POST" => "get",
                "DELETE" => "delete",
                _ => "points",
            },
        },
        Some("index") => "index",
        Some("snapshots") => "snapshots",
        None => match method {
            "PUT" => "create_collection",
            "DELETE" => "delete_collection",
            "PATCH" => "update_collection",
            "GET" => "get_collection",
            _ => "collection",
        },
        Some(_) => return None,
    };

    let attrs = vec![
        ("db.system", json!("qdrant")),
        ("db.collection.name", json!(collection)),
        ("db.operation.name", json!(op)),
    ];
    Some(SemanticEnrichment {
        span_name: Some(format!("qdrant {op} {collection}")),
        kind_override: None,
        attrs,
    })
}

/// Extracts a simple top-level JSON string field value (e.g. `"model":"gpt-4o"`)
/// without parsing or retaining prompts, messages, or variables.
fn json_str_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = body.find(&needle)?;
    let rest = body[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let val = &rest[..end];
    if val.is_empty() || val.len() > 128 || val.contains('\\') {
        return None;
    }
    Some(val.to_owned())
}

fn classify_genai(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    if method != "POST" {
        return None;
    }
    let host = meta
        .host
        .as_deref()
        .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase())
        .unwrap_or_default();

    let (system, op, path_model): (&str, &str, Option<String>) = if host == "api.openai.com" || host.ends_with(".openai.azure.com") {
        let sys = if host.ends_with(".openai.azure.com") { "az.ai.openai" } else { "openai" };
        let op = if path.contains("/chat/completions") {
            "chat"
        } else if path.contains("/responses") {
            "responses"
        } else if path.contains("/embeddings") {
            "embeddings"
        } else if path.contains("/completions") {
            "text_completion"
        } else {
            return None;
        };
        (sys, op, None)
    } else if host == "api.anthropic.com" && path.contains("/messages") {
        ("anthropic", "chat", None)
    } else if host == "generativelanguage.googleapis.com" && path.contains("/models/") {
        // e.g. /v1beta/models/gemini-2.5-pro:generateContent
        let after = path.split("/models/").nth(1)?;
        let (m, act) = after.split_once(':').unwrap_or((after, "generate"));
        let op = if act.contains("embed") { "embeddings" } else { "chat" };
        ("gcp.gemini", op, Some(m.chars().take(128).collect()))
    } else if path == "/api/chat" || path == "/api/generate" || path == "/api/embed" || path == "/api/embeddings" {
        let op = if path.contains("embed") { "embeddings" } else { "chat" };
        ("ollama", op, None)
    } else {
        return None;
    };

    let model = path_model.or_else(|| meta.body_preview.as_deref().and_then(|b| json_str_field(b, "model")));
    let mut attrs = vec![
        ("gen_ai.system", json!(system)),
        ("gen_ai.operation.name", json!(op)),
    ];
    let span_name = match model {
        Some(m) => {
            attrs.push(("gen_ai.request.model", json!(m)));
            Some(format!("{op} {m}"))
        }
        None => Some(format!("{op} {system}")),
    };
    Some(SemanticEnrichment { span_name, kind_override: None, attrs })
}

fn classify_gcp(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    let host = meta
        .host
        .as_deref()?
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let prefix = host.strip_suffix(".googleapis.com")?;
    let service = match prefix {
        "storage" => "GCS",
        "pubsub" => "PubSub",
        "firestore" => "Firestore",
        "bigquery" => "BigQuery",
        "spanner" => "Spanner",
        "secretmanager" => "SecretManager",
        _ => return None,
    };
    let mut attrs = vec![
        ("cloud.provider", json!("gcp")),
        ("rpc.system", json!("gcp-api")),
        ("rpc.service", json!(service)),
    ];
    let mut kind_override = None;
    let op = if service == "PubSub" {
        attrs.push(("messaging.system", json!("gcp_pubsub")));
        if path.ends_with(":publish") {
            attrs.push(("messaging.operation.name", json!("publish")));
            kind_override = Some("PRODUCER");
            "publish"
        } else if path.ends_with(":pull") {
            attrs.push(("messaging.operation.name", json!("receive")));
            kind_override = Some("CONSUMER");
            "pull"
        } else {
            method
        }
    } else {
        method
    };
    attrs.push(("rpc.method", json!(op)));
    Some(SemanticEnrichment {
        span_name: Some(format!("{service}.{op}")),
        kind_override,
        attrs,
    })
}

fn classify_azure(method: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    let host = meta
        .host
        .as_deref()?
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let (service, msg_sys) = if host.ends_with(".blob.core.windows.net") {
        ("AzureBlob", None)
    } else if host.ends_with(".servicebus.windows.net") {
        ("AzureServiceBus", Some("servicebus"))
    } else if host.ends_with(".documents.azure.com") {
        ("CosmosDB", None)
    } else if host.ends_with(".vault.azure.net") {
        ("KeyVault", None)
    } else {
        return None;
    };
    let mut attrs = vec![
        ("cloud.provider", json!("azure")),
        ("rpc.system", json!("azure-api")),
        ("rpc.service", json!(service)),
        ("rpc.method", json!(method)),
    ];
    if let Some(ms) = msg_sys {
        attrs.push(("messaging.system", json!(ms)));
    }
    Some(SemanticEnrichment {
        span_name: Some(format!("{service}.{method}")),
        kind_override: None,
        attrs,
    })
}

fn classify_graphql(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    if method != "POST" || !path.to_ascii_lowercase().ends_with("/graphql") {
        return None;
    }
    let body = meta.body_preview.as_deref()?;
    if !body.contains("\"query\"") {
        return None;
    }
    let op_name = json_str_field(body, "operationName");
    let op_type = if body.contains("mutation") {
        "mutation"
    } else if body.contains("subscription") {
        "subscription"
    } else {
        "query"
    };
    let mut attrs = vec![("graphql.operation.type", json!(op_type))];
    let span_name = match op_name {
        Some(n) => {
            attrs.push(("graphql.operation.name", json!(n)));
            Some(format!("graphql {op_type} {n}"))
        }
        None => Some(format!("graphql {op_type}")),
    };
    Some(SemanticEnrichment { span_name, kind_override: None, attrs })
}

/// Classifies an outgoing HTTP/1.1, HTTP/2, or HTTP/3 `CLIENT` span into a higher-level
/// cloud, GenAI, GraphQL, or database semantic convention when recognized.
pub(crate) fn enrich_http_client(method: &str, path: &str, meta: &HttpMeta) -> Option<SemanticEnrichment> {
    if let Some(e) = classify_genai(method, path, meta) {
        return Some(e);
    }
    if let Some(e) = classify_aws(method, path, meta) {
        return Some(e);
    }
    if let Some(e) = classify_gcp(method, path, meta) {
        return Some(e);
    }
    if let Some(e) = classify_azure(method, meta) {
        return Some(e);
    }
    if let Some(e) = classify_clickhouse(meta) {
        return Some(e);
    }
    if let Some(e) = classify_qdrant_http(method, path) {
        return Some(e);
    }
    if let Some(e) = classify_es_opensearch(method, path, meta) {
        return Some(e);
    }
    if let Some(e) = classify_graphql(method, path, meta) {
        return Some(e);
    }
    None
}

/// Enriches recognized gRPC services (currently `qdrant.*`) with database semantics.
pub(crate) fn enrich_grpc(service: &str, method: &str) -> Option<SemanticEnrichment> {
    if service.starts_with("qdrant.") {
        return Some(SemanticEnrichment {
            span_name: None,
            kind_override: None,
            attrs: vec![
                ("db.system", json!("qdrant")),
                ("db.operation.name", json!(method)),
            ],
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::extract_meta;

    fn attr<'a>(e: &'a SemanticEnrichment, key: &str) -> Option<&'a Value> {
        e.attrs.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    #[test]
    fn aws_dynamodb_x_amz_target() {
        let raw = b"POST / HTTP/1.1\r\nHost: dynamodb.us-east-1.amazonaws.com\r\nX-Amz-Target: DynamoDB_20120810.GetItem\r\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIASECRET/20261214/us-east-1/dynamodb/aws4_request\r\n\r\n";
        let meta = extract_meta(raw);
        let e = enrich_http_client("POST", "/", &meta).expect("aws dynamodb");
        assert_eq!(e.span_name.as_deref(), Some("DynamoDB.GetItem"));
        assert_eq!(attr(&e, "cloud.provider"), Some(&json!("aws")));
        assert_eq!(attr(&e, "cloud.region"), Some(&json!("us-east-1")));
        assert_eq!(attr(&e, "rpc.system"), Some(&json!("aws-api")));
        assert_eq!(attr(&e, "rpc.service"), Some(&json!("DynamoDB")));
        assert_eq!(attr(&e, "rpc.method"), Some(&json!("GetItem")));
    }

    #[test]
    fn aws_s3_virtual_hosted_and_path_style() {
        let vh = HttpMeta {
            host: Some("my-bucket.s3.eu-west-1.amazonaws.com".into()),
            aws_sigv4: Some(("eu-west-1".into(), "s3".into())),
            ..Default::default()
        };
        let e1 = enrich_http_client("PUT", "/photos/cat.png", &vh).expect("vh s3");
        assert_eq!(e1.span_name.as_deref(), Some("S3.PutObject"));
        assert_eq!(attr(&e1, "aws.s3.bucket"), Some(&json!("my-bucket")));

        let ps = HttpMeta {
            host: Some("s3.us-east-1.amazonaws.com".into()),
            aws_sigv4: Some(("us-east-1".into(), "s3".into())),
            ..Default::default()
        };
        let e2 = enrich_http_client("GET", "/archive-bucket/2026/log.gz", &ps).expect("ps s3");
        assert_eq!(e2.span_name.as_deref(), Some("S3.GetObject"));
        assert_eq!(attr(&e2, "aws.s3.bucket"), Some(&json!("archive-bucket")));
    }

    #[test]
    fn aws_sqs_send_and_receive() {
        let meta = HttpMeta {
            host: Some("sqs.us-west-2.amazonaws.com".into()),
            amz_target: Some("AmazonSQS.SendMessage".into()),
            aws_sigv4: Some(("us-west-2".into(), "sqs".into())),
            ..Default::default()
        };
        let e = enrich_http_client("POST", "/123456789012/orders-queue", &meta).expect("sqs");
        assert_eq!(e.span_name.as_deref(), Some("SQS.SendMessage"));
        assert_eq!(e.kind_override, Some("PRODUCER"));
        assert_eq!(attr(&e, "messaging.system"), Some(&json!("aws_sqs")));
        assert_eq!(attr(&e, "messaging.destination.name"), Some(&json!("orders-queue")));
        assert_eq!(attr(&e, "messaging.operation.name"), Some(&json!("send")));
    }

    #[test]
    fn clickhouse_http_query_and_sanitization() {
        let raw = b"POST /?database=analytics&query=SELECT%20*%20FROM%20users%20WHERE%20email%20%3D%20%27alice%40example.com%27%20AND%20id%20%3D%2042 HTTP/1.1\r\nHost: ch:8123\r\nX-ClickHouse-Format: RowBinary\r\n\r\n";
        let meta = extract_meta(raw);
        let e = enrich_http_client("POST", "/", &meta).expect("clickhouse");
        assert_eq!(e.span_name.as_deref(), Some("SELECT analytics"));
        assert_eq!(attr(&e, "db.system"), Some(&json!("clickhouse")));
        assert_eq!(attr(&e, "db.namespace"), Some(&json!("analytics")));
        assert_eq!(attr(&e, "db.operation.name"), Some(&json!("SELECT")));
        let sql = attr(&e, "db.query.text").unwrap().as_str().unwrap();
        assert_eq!(sql, "SELECT * FROM users WHERE email = ? AND id = ?");
        assert!(!sql.contains("alice"));
        assert!(!sql.contains("42"));
    }

    #[test]
    fn elasticsearch_and_opensearch_client_spans() {
        let es = enrich_http_client("POST", "/orders/_search", &HttpMeta::default()).expect("es");
        assert_eq!(es.span_name.as_deref(), Some("elasticsearch _search orders"));
        assert_eq!(attr(&es, "db.system"), Some(&json!("elasticsearch")));
        assert_eq!(attr(&es, "db.collection.name"), Some(&json!("orders")));
        assert_eq!(attr(&es, "db.operation.name"), Some(&json!("_search")));

        let os_meta = HttpMeta { user_agent: Some("opensearch-rs/2.3.0".into()), ..Default::default() };
        let os = enrich_http_client("POST", "/_bulk", &os_meta).expect("opensearch");
        assert_eq!(attr(&os, "db.system"), Some(&json!("opensearch")));
        assert_eq!(attr(&os, "db.operation.name"), Some(&json!("_bulk")));
    }

    #[test]
    fn qdrant_http_and_grpc_spans() {
        let qh = enrich_http_client("POST", "/collections/docs/points/search", &HttpMeta::default()).expect("qdrant http");
        assert_eq!(qh.span_name.as_deref(), Some("qdrant search docs"));
        assert_eq!(attr(&qh, "db.system"), Some(&json!("qdrant")));
        assert_eq!(attr(&qh, "db.collection.name"), Some(&json!("docs")));
        assert_eq!(attr(&qh, "db.operation.name"), Some(&json!("search")));

        let qg = enrich_grpc("qdrant.Points", "Search").expect("qdrant grpc");
        assert_eq!(attr(&qg, "db.system"), Some(&json!("qdrant")));
        assert_eq!(attr(&qg, "db.operation.name"), Some(&json!("Search")));
        assert!(enrich_grpc("payments.Billing", "Charge").is_none());
    }

    #[test]
    fn genai_openai_anthropic_gemini_without_prompt_leak() {
        let openai = HttpMeta {
            host: Some("api.openai.com".into()),
            body_preview: Some(r#"{"model":"gpt-4o","messages":[{"role":"user","content":"SECRET_PROMPT"}]}"#.into()),
            ..Default::default()
        };
        let e1 = enrich_http_client("POST", "/v1/chat/completions", &openai).expect("openai");
        assert_eq!(e1.span_name.as_deref(), Some("chat gpt-4o"));
        assert_eq!(attr(&e1, "gen_ai.system"), Some(&json!("openai")));
        assert_eq!(attr(&e1, "gen_ai.request.model"), Some(&json!("gpt-4o")));
        assert!(!format!("{:?}", e1.attrs).contains("SECRET_PROMPT"));

        let gemini = HttpMeta {
            host: Some("generativelanguage.googleapis.com".into()),
            ..Default::default()
        };
        let e2 = enrich_http_client("POST", "/v1beta/models/gemini-2.5-pro:generateContent", &gemini).expect("gemini");
        assert_eq!(e2.span_name.as_deref(), Some("chat gemini-2.5-pro"));
        assert_eq!(attr(&e2, "gen_ai.system"), Some(&json!("gcp.gemini")));
    }

    #[test]
    fn gcp_azure_and_graphql_client_enrichment() {
        let gcp = HttpMeta { host: Some("pubsub.googleapis.com".into()), ..Default::default() };
        let eg = enrich_http_client("POST", "/v1/projects/p/topics/t:publish", &gcp).expect("gcp pubsub");
        assert_eq!(eg.span_name.as_deref(), Some("PubSub.publish"));
        assert_eq!(eg.kind_override, Some("PRODUCER"));
        assert_eq!(attr(&eg, "cloud.provider"), Some(&json!("gcp")));

        let az = HttpMeta { host: Some("acct.blob.core.windows.net".into()), ..Default::default() };
        let ea = enrich_http_client("PUT", "/container/file.bin", &az).expect("azure blob");
        assert_eq!(ea.span_name.as_deref(), Some("AzureBlob.PUT"));
        assert_eq!(attr(&ea, "cloud.provider"), Some(&json!("azure")));

        let gql = HttpMeta {
            body_preview: Some(r#"{"operationName":"CreateOrder","query":"mutation CreateOrder { id }","variables":{"card":"SECRET"}}"#.into()),
            ..Default::default()
        };
        let eq = enrich_http_client("POST", "/graphql", &gql).expect("graphql");
        assert_eq!(eq.span_name.as_deref(), Some("graphql mutation CreateOrder"));
        assert_eq!(attr(&eq, "graphql.operation.type"), Some(&json!("mutation")));
        assert_eq!(attr(&eq, "graphql.operation.name"), Some(&json!("CreateOrder")));
        assert!(!format!("{:?}", eq.attrs).contains("SECRET"));
    }
}
