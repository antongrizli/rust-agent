//! Shared allowlist for SDK spans and read-only trace extraction.
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn field(key: &str, v: &Value) -> Option<(&'static str, Value)> {
    let key = key
        .strip_prefix("genai.")
        .or_else(|| key.strip_prefix("gen_ai."))
        .unwrap_or(key);
    let name = match key {
        "system" => "gen_ai.system",
        "provider.name" => "gen_ai.provider.name",
        "operation.name" => "gen_ai.operation.name",
        "request.model" => "gen_ai.request.model",
        "response.id" => "gen_ai.response.id",
        "request.reasoning_effort" => "gen_ai.request.reasoning_effort",
        "request.model_context_window" => "gen_ai.request.model_context_window",
        "response.model" => "gen_ai.response.model",
        "agent.name" => "gen_ai.agent.name",
        "conversation.id" => "gen_ai.conversation.id",
        "tool.call.id" => "gen_ai.tool.call.id",
        "tool.type" => "gen_ai.tool.type",
        "tool.name" => "gen_ai.tool.name",
        "usage.input_tokens" | "usage.prompt_tokens" => "gen_ai.usage.input_tokens",
        "usage.output_tokens" | "usage.completion_tokens" => "gen_ai.usage.output_tokens",
        "usage.total_tokens" => "gen_ai.usage.total_tokens",
        "usage.cache_creation.input_tokens" => "gen_ai.usage.cache_creation.input_tokens",
        "usage.cache_read.input_tokens" => "gen_ai.usage.cache_read.input_tokens",
        "usage.reasoning.output_tokens" => "gen_ai.usage.reasoning.output_tokens",
        "response.time_to_first_token" => "gen_ai.response.time_to_first_token",
        "response.time_to_first_chunk" => "gen_ai.response.time_to_first_chunk",
        "agent.gen_ai.ttft_ms" => "agent.gen_ai.ttft_ms",
        "agent.gen_ai.capture_partial" => {
            return Some(("agent.gen_ai.capture_partial", json!(v.as_bool()?)));
        }
        "agent.gen_ai.tool_calls" => "agent.gen_ai.tool_calls",
        _ => return None,
    };
    let value = if name.contains(".usage.")
        || matches!(
            name,
            "agent.gen_ai.tool_calls" | "gen_ai.request.model_context_window"
        ) {
        json!(v.as_u64().or_else(|| v.as_str()?.parse().ok())?)
    } else if name.contains(".time_to_") || name.ends_with("ttft_ms") {
        let n = v.as_f64().or_else(|| v.as_str()?.parse().ok())?;
        if !n.is_finite() || n < 0. {
            return None;
        }
        json!(n)
    } else {
        json!(crate::decoders::responses::label(v)?)
    };
    Some((name, value))
}

fn is_ai(key: &str) -> bool {
    key.starts_with("gen_ai.") || key.starts_with("genai.") || key.starts_with("agent.gen_ai.")
}

pub fn normalize(attrs: &mut BTreeMap<String, Value>) {
    if !attrs.keys().any(|k| is_ai(k)) {
        return;
    }
    let mut safe = BTreeMap::new();
    attrs.retain(|k, v| {
        if !is_ai(k) {
            return true;
        }
        if let Some((name, value)) = field(k, v) {
            if k == name {
                safe.insert(name.to_owned(), value);
            } else {
                safe.entry(name.to_owned()).or_insert(value);
            }
        }
        false
    });
    if let Some(provider) = safe
        .get("gen_ai.provider.name")
        .or_else(|| safe.get("gen_ai.system"))
        .cloned()
    {
        safe.entry("gen_ai.system".into())
            .or_insert(provider.clone());
        safe.entry("gen_ai.provider.name".into())
            .or_insert(provider);
    }
    if let Some(total) = safe
        .get("gen_ai.usage.input_tokens")
        .and_then(Value::as_u64)
        .zip(
            safe.get("gen_ai.usage.output_tokens")
                .and_then(Value::as_u64),
        )
        .and_then(|(i, o)| i.checked_add(o))
    {
        safe.entry("gen_ai.usage.total_tokens".into())
            .or_insert(json!(total));
    }
    attrs.append(&mut safe);
}

fn extract(value: &Value, out: &mut impl std::io::Write) -> std::io::Result<()> {
    if let Some(items) = value.as_array() {
        for item in items {
            extract(item, out)?
        }
        return Ok(());
    }
    // A Jaeger fixture dump can also be keyed by trace ID.
    if let Some(map) = value.as_object() {
        for (k, v) in map {
            if k.len() == 32 && k.bytes().all(|b| b.is_ascii_hexdigit()) && v.is_array() {
                extract(v, out)?;
            }
        }
    }
    for k in ["result", "resourceSpans", "scopeSpans", "spans", "data"] {
        if let Some(child) = value.get(k) {
            return extract(child, out);
        }
    }
    if value
        .get("spanId")
        .or_else(|| value.get("span_id"))
        .or_else(|| value.get("spanID"))
        .is_none()
    {
        return Ok(());
    }
    let mut safe = BTreeMap::new();
    let attrs = value.get("attributes").unwrap_or(&value["tags"]);
    if let Some(map) = attrs.as_object() {
        for (k, v) in map {
            if is_ai(k) {
                safe.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(list) = attrs.as_array() {
        for a in list {
            let Some(k) = a["key"].as_str().filter(|s| is_ai(s)) else {
                continue;
            };
            let v = &a["value"];
            let plain = ["stringValue", "intValue", "doubleValue"]
                .iter()
                .find_map(|k| v.get(*k))
                .unwrap_or(v);
            safe.insert(k.into(), plain.clone());
        }
    }
    normalize(&mut safe);
    if !safe.is_empty() {
        let id = |keys: [&str; 3]| {
            keys.iter()
                .find_map(|k| value.get(*k)?.as_str())
                .filter(|s| matches!(s.len(), 16 | 32) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        writeln!(
            out,
            "{}",
            json!({"trace_id":id(["traceId","trace_id","traceID"]),"span_id":id(["spanId","span_id","spanID"]),"parent_span_id":id(["parentSpanId","parent_span_id","parentSpanID"]),"attributes":safe})
        )?;
    }
    Ok(())
}

pub fn collect(input: impl std::io::Read, mut output: impl std::io::Write) -> std::io::Result<()> {
    for item in
        serde_json::Deserializer::from_reader(std::io::BufReader::new(input)).into_iter::<Value>()
    {
        extract(&item?, &mut output)?
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_and_jaeger_attributes_are_normalized_without_content() {
        let span = json!({"spanId":"1234567890abcdef","attributes":[
            {"key":"gen_ai.usage.prompt_tokens","value":{"intValue":"14"}},
            {"key":"gen_ai.prompt","value":{"stringValue":"TEST_SECRET"}},
            {"key":"gen_ai.provider.name","value":{"stringValue":"openai"}},
            {"key":"gen_ai.tool.call.arguments","value":{"stringValue":"TEST_SECRET"}}]});
        let mut output = vec![];
        let data=json!({"result":{"resourceSpans":[{"scopeSpans":[{"spans":[span,{"spanId":"unknown"}]}]}]}}).to_string();
        collect(data.as_bytes(), &mut output).unwrap();
        let v: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(v["attributes"]["gen_ai.usage.input_tokens"], 14);
        assert_eq!(v["attributes"]["gen_ai.system"], "openai");
        assert!(!v.to_string().contains("TEST_SECRET"));
        assert!(collect(&data.as_bytes()[..10], vec![]).is_err());
        let grouped = json!({"0123456789abcdef0123456789abcdef":[span]}).to_string();
        let mut second = vec![];
        collect(grouped.as_bytes(), &mut second).unwrap();
        assert_eq!(output, second);
    }
}
