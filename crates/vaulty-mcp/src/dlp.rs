use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub const IMAGE_BLOCKED_NOTICE: &str = "[IMAGE BLOCKED BY VAULTY SECRET POLICY]";

pub struct DlpRedactor {
    automaton: Option<AhoCorasick>,
    replacements: Vec<String>,
    pattern_count: usize,
    build_failed: bool,
}

impl fmt::Debug for DlpRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DlpRedactor")
            .field("pattern_count", &self.pattern_count)
            .finish()
    }
}

impl DlpRedactor {
    pub fn from_secrets(secrets: &[(String, Zeroizing<String>)]) -> Self {
        let mut seen: HashSet<ZeroizingPattern> = HashSet::new();
        let mut patterns: Vec<Zeroizing<String>> = Vec::new();
        let mut replacements: Vec<String> = Vec::new();

        for (key, raw) in secrets {
            if raw.chars().count() < 2 {
                continue;
            }

            let replacement = format!("[REDACTED:{key}]");

            // Raw form (minimum length 2 Unicode scalar values)
            push_variant(
                raw.clone(),
                2,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            // Compact form without whitespace, dashes, or underscores
            let mut compact = Zeroizing::new(String::with_capacity(raw.len()));
            for ch in raw.chars() {
                if !ch.is_whitespace() && !matches!(ch, '-' | '_') {
                    compact.push(ch);
                }
            }
            push_variant(
                compact.clone(),
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            // URL-encoded (NON_ALPHANUMERIC) uppercase and lowercase hex escapes, plus '+' space variants
            let mut pct_upper = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(3)));
            for fragment in utf8_percent_encode(raw.as_str(), NON_ALPHANUMERIC) {
                pct_upper.push_str(fragment);
            }
            push_variant(
                pct_upper.clone(),
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            let pct_lower = lowercase_percent_escapes(&pct_upper);
            push_variant(
                pct_lower.clone(),
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            let pct_upper_plus = replace_into_zeroizing(&pct_upper, "%20", "+");
            push_variant(
                pct_upper_plus,
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            let pct_lower_plus = replace_into_zeroizing(&pct_lower, "%20", "+");
            push_variant(
                pct_lower_plus,
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            if raw.contains(' ') {
                let raw_plus = replace_into_zeroizing(raw, " ", "+");
                push_variant(
                    raw_plus,
                    3,
                    &replacement,
                    &mut seen,
                    &mut patterns,
                    &mut replacements,
                );
            }

            // Base64 STANDARD & URL_SAFE_NO_PAD for raw
            let b64_raw_std = encode_base64_into_zeroizing(&STANDARD, raw.as_bytes(), true);
            push_variant(
                b64_raw_std,
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            let b64_raw_url = encode_base64_into_zeroizing(&URL_SAFE_NO_PAD, raw.as_bytes(), false);
            push_variant(
                b64_raw_url,
                3,
                &replacement,
                &mut seen,
                &mut patterns,
                &mut replacements,
            );

            // Additional base64 alphabets/paddings, hex and JSON-escaped forms of the raw secret.
            for (engine_kind, padded) in [(0u8, false), (1u8, true)] {
                let enc = if engine_kind == 0 {
                    encode_base64_into_zeroizing(&STANDARD_NO_PAD, raw.as_bytes(), padded)
                } else {
                    encode_base64_into_zeroizing(&URL_SAFE, raw.as_bytes(), padded)
                };
                push_variant(
                    enc,
                    3,
                    &replacement,
                    &mut seen,
                    &mut patterns,
                    &mut replacements,
                );
            }
            let hex_lower = encode_hex_into_zeroizing(raw.as_bytes(), false);
            let hex_upper = encode_hex_into_zeroizing(raw.as_bytes(), true);
            for hx in [hex_lower, hex_upper] {
                push_variant(
                    hx,
                    4,
                    &replacement,
                    &mut seen,
                    &mut patterns,
                    &mut replacements,
                );
            }
            if let Ok(json_str) = serde_json::to_string(raw.as_str()) {
                let json_str = Zeroizing::new(json_str);
                if json_str.len() >= 2 {
                    let inner = Zeroizing::new(json_str[1..json_str.len() - 1].to_string());
                    if inner.as_str() != raw.as_str() {
                        push_variant(
                            inner,
                            2,
                            &replacement,
                            &mut seen,
                            &mut patterns,
                            &mut replacements,
                        );
                    }
                }
            }

            // Base64 STANDARD & URL_SAFE_NO_PAD for compact (when compact has meaningful length)
            if compact.chars().count() >= 2 {
                let b64_compact_std =
                    encode_base64_into_zeroizing(&STANDARD, compact.as_bytes(), true);
                push_variant(
                    b64_compact_std,
                    3,
                    &replacement,
                    &mut seen,
                    &mut patterns,
                    &mut replacements,
                );

                let b64_compact_url =
                    encode_base64_into_zeroizing(&URL_SAFE_NO_PAD, compact.as_bytes(), false);
                push_variant(
                    b64_compact_url,
                    3,
                    &replacement,
                    &mut seen,
                    &mut patterns,
                    &mut replacements,
                );
            }
        }

        let pattern_count = patterns.len();
        let (automaton, build_failed) = if patterns.is_empty() {
            (None, false)
        } else {
            match AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(patterns.iter().map(|p| p.as_bytes()))
            {
                Ok(ac) => (Some(ac), false),
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        pattern_count,
                        "failed to build DLP Aho-Corasick automaton"
                    );
                    (None, true)
                }
            }
        };

        Self {
            automaton,
            replacements,
            pattern_count,
            build_failed,
        }
    }

    pub fn redact_str(&self, input: &str) -> String {
        if self.build_failed {
            return "[REDACTED:DLP_UNAVAILABLE]".to_string();
        }
        match &self.automaton {
            Some(ac) => ac.replace_all(input, &self.replacements),
            None => input.to_string(),
        }
    }

    pub fn redact_json(&self, value: &mut Value) {
        if self.pattern_count == 0 && !self.build_failed {
            return;
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                *s = self.redact_str(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json(item);
                }
            }
            Value::Object(map) => {
                let entries = std::mem::take(map);
                for (k, mut v) in entries {
                    let redacted_key = self.redact_str(&k);
                    self.redact_json(&mut v);
                    map.insert(redacted_key, v);
                }
            }
        }
    }
}

fn is_image_block(block: &Value) -> bool {
    let mime_is_image = |v: &Value| {
        v.get("mimeType")
            .and_then(Value::as_str)
            .is_some_and(|mime| mime.trim().to_ascii_lowercase().starts_with("image/"))
    };
    match block.get("type").and_then(Value::as_str) {
        Some("image" | "audio") => true,
        Some("resource") => block.get("resource").is_some_and(mime_is_image),
        // Bare `resources/read` entries: `{ uri, mimeType: "image/*", blob }`.
        _ => block.get("blob").is_some() && mime_is_image(block),
    }
}

fn strip_images_recursive(value: &mut Value, depth: usize) -> usize {
    if depth > 64 {
        return 0;
    }
    let mut stripped = 0;
    let replace = |block: &mut Value| {
        *block = json!({
            "type": "text",
            "text": IMAGE_BLOCKED_NOTICE,
        });
    };
    match value {
        Value::Array(items) => {
            for item in items {
                if is_image_block(item) {
                    replace(item);
                    stripped += 1;
                } else {
                    stripped += strip_images_recursive(item, depth + 1);
                }
            }
        }
        Value::Object(map) => {
            for (_, child) in map.iter_mut() {
                if is_image_block(child) {
                    replace(child);
                    stripped += 1;
                } else {
                    stripped += strip_images_recursive(child, depth + 1);
                }
            }
        }
        _ => {}
    }
    stripped
}

/// Replaces image/audio blocks anywhere in a result payload (`content`,
/// `structuredContent`, `contents`, `messages`, ...) with a text notice.
pub fn strip_image_blocks(value: &mut Value) -> usize {
    strip_images_recursive(value, 0)
}

#[derive(Clone, PartialEq, Eq)]
struct ZeroizingPattern(Zeroizing<String>);

impl Hash for ZeroizingPattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

fn push_variant(
    variant: Zeroizing<String>,
    min_chars: usize,
    replacement: &str,
    seen: &mut HashSet<ZeroizingPattern>,
    patterns: &mut Vec<Zeroizing<String>>,
    replacements: &mut Vec<String>,
) {
    if variant.chars().count() >= min_chars && seen.insert(ZeroizingPattern(variant.clone())) {
        patterns.push(variant);
        replacements.push(replacement.to_string());
    }
}

fn replace_into_zeroizing(src: &str, needle: &str, replacement: &str) -> Zeroizing<String> {
    if needle.is_empty() {
        let mut out = Zeroizing::new(String::with_capacity(src.len()));
        out.push_str(src);
        return out;
    }
    let count = src.matches(needle).count();
    let extra = count.saturating_mul(replacement.len().saturating_sub(needle.len()));
    let mut out = Zeroizing::new(String::with_capacity(src.len().saturating_add(extra)));
    let mut rest = src;
    while let Some(idx) = rest.find(needle) {
        out.push_str(&rest[..idx]);
        out.push_str(replacement);
        rest = &rest[idx + needle.len()..];
    }
    out.push_str(rest);
    out
}

fn encode_base64_into_zeroizing<E: Engine>(
    engine: &E,
    bytes: &[u8],
    padded: bool,
) -> Zeroizing<String> {
    let cap = base64::encoded_len(bytes.len(), padded).unwrap_or(0);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    engine.encode_string(bytes, &mut out);
    out
}

fn encode_hex_into_zeroizing(bytes: &[u8], upper: bool) -> Zeroizing<String> {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let table = if upper { UPPER } else { LOWER };
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0f) as usize] as char);
    }
    out
}

fn lowercase_percent_escapes(encoded: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(encoded.len()));
    let bytes = encoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_lowercase());
            out.push((bytes[i + 2] as char).to_ascii_lowercase());
            i += 3;
        } else if let Some(ch) = encoded[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    use serde_json::json;

    use super::*;

    #[test]
    fn redacts_raw_normalized_url_encoded_and_base64_variants() {
        let raw = "4111-2222 3333_4444/AB";
        let compact = "4111222233334444/AB";
        let url_upper = utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
        let url_lower = lowercase_percent_escapes(&url_upper);
        let url_upper_plus = url_upper.replace("%20", "+");
        let url_lower_plus = url_lower.replace("%20", "+");
        let raw_plus = raw.replace(' ', "+");
        let b64_raw_std = STANDARD.encode(raw.as_bytes());
        let b64_raw_url = URL_SAFE_NO_PAD.encode(raw.as_bytes());
        let b64_compact_std = STANDARD.encode(compact.as_bytes());
        let b64_compact_url = URL_SAFE_NO_PAD.encode(compact.as_bytes());

        let redactor = DlpRedactor::from_secrets(&[(
            "STRIPE_CARD".to_string(),
            Zeroizing::new(raw.to_string()),
        )]);

        for variant in [
            raw,
            compact,
            &url_upper,
            &url_lower,
            &url_upper_plus,
            &url_lower_plus,
            &raw_plus,
            &b64_raw_std,
            &b64_raw_url,
            &b64_compact_std,
            &b64_compact_url,
        ] {
            let input = format!("leaked={variant}&ok=true");
            let redacted = redactor.redact_str(&input);
            assert_eq!(
                redacted, "leaked=[REDACTED:STRIPE_CARD]&ok=true",
                "failed to redact variant {variant}"
            );
        }

        let debug_output = format!("{redactor:?}");
        assert!(debug_output.contains("pattern_count"));
        assert!(!debug_output.contains(raw));
        assert!(!debug_output.contains(compact));
        assert!(!debug_output.contains("STRIPE_CARD"));
    }

    #[test]
    fn redacts_nested_json_values_and_object_keys() {
        let secret = "sk_live_9988-7766";
        let compact = "sklive99887766";
        let b64 = STANDARD.encode(secret.as_bytes());

        let redactor = DlpRedactor::from_secrets(&[(
            "API_KEY".to_string(),
            Zeroizing::new(secret.to_string()),
        )]);

        let mut payload = json!({
            "ok": true,
            "count": 42,
            "nothing": null,
            format!("header-{secret}"): format!("Bearer {compact}"),
            "nested": {
                "items": [
                    "safe",
                    format!("encoded={b64}"),
                    { format!("key_{compact}"): secret }
                ]
            }
        });

        redactor.redact_json(&mut payload);

        assert_eq!(payload["ok"], json!(true));
        assert_eq!(payload["count"], json!(42));
        assert_eq!(payload["nothing"], json!(null));
        assert_eq!(
            payload["header-[REDACTED:API_KEY]"],
            json!("Bearer [REDACTED:API_KEY]")
        );
        assert!(payload.get(format!("header-{secret}")).is_none());
        assert_eq!(payload["nested"]["items"][0], json!("safe"));
        assert_eq!(
            payload["nested"]["items"][1],
            json!("encoded=[REDACTED:API_KEY]")
        );
        assert_eq!(
            payload["nested"]["items"][2]["key_[REDACTED:API_KEY]"],
            json!("[REDACTED:API_KEY]")
        );
    }

    #[test]
    fn strip_image_blocks_replaces_only_images_in_content_array() {
        let mut payload = json!({
            "content": [
                { "type": "text", "text": "hello" },
                { "type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png" },
                { "type": "resource", "resource": { "uri": "file:///a.txt" } },
                { "type": "image", "data": "/9j/4AAQ", "mimeType": "image/jpeg" }
            ],
            "isError": false
        });

        let stripped = strip_image_blocks(&mut payload);
        assert_eq!(stripped, 2);
        assert_eq!(
            payload["content"][0],
            json!({ "type": "text", "text": "hello" })
        );
        assert_eq!(
            payload["content"][1],
            json!({ "type": "text", "text": IMAGE_BLOCKED_NOTICE })
        );
        assert_eq!(
            payload["content"][2],
            json!({ "type": "resource", "resource": { "uri": "file:///a.txt" } })
        );
        assert_eq!(
            payload["content"][3],
            json!({ "type": "text", "text": IMAGE_BLOCKED_NOTICE })
        );

        let mut no_content = json!({ "ok": true });
        assert_eq!(strip_image_blocks(&mut no_content), 0);
    }

    #[test]
    fn enforces_minimum_lengths_and_handles_empty_secrets() {
        let empty = DlpRedactor::from_secrets(&[]);
        assert_eq!(empty.redact_str("anything"), "anything");
        let mut val = json!({"a": "b"});
        empty.redact_json(&mut val);
        assert_eq!(val, json!({"a": "b"}));

        let short_redactor = DlpRedactor::from_secrets(&[
            ("ONE_CHAR".to_string(), Zeroizing::new("z".to_string())),
            ("TWO_CHAR".to_string(), Zeroizing::new("xy".to_string())),
            ("SPACE_THREE".to_string(), Zeroizing::new("a b".to_string())),
        ]);

        // 1-char secret and its base64 "eg==" must NOT be redacted
        assert_eq!(short_redactor.redact_str("z eg=="), "z eg==");
        // 2-char raw secret IS redacted
        assert_eq!(
            short_redactor.redact_str("val=xy"),
            "val=[REDACTED:TWO_CHAR]"
        );
        // 3-char raw "a b" IS redacted, but 2-char derived compact "ab" (< 3) is NOT redacted
        assert_eq!(
            short_redactor.redact_str("a b and ab"),
            "[REDACTED:SPACE_THREE] and ab"
        );
    }

    #[test]
    fn ignores_single_multibyte_characters() {
        let redactor = DlpRedactor::from_secrets(&[
            ("ACUTE_E".to_string(), Zeroizing::new("é".to_string())),
            ("EURO".to_string(), Zeroizing::new("€".to_string())),
            ("EURO_DASH".to_string(), Zeroizing::new("€-".to_string())),
        ]);

        // Single multi-byte scalar values ("é" = 2 UTF-8 bytes, "€" = 3 UTF-8 bytes) must NOT
        // pass the 2-char raw guard, nor should their derived forms be added.
        let euro_pct = utf8_percent_encode("€", NON_ALPHANUMERIC).to_string();
        let euro_b64 = STANDARD.encode("€".as_bytes());
        let sample = format!("café costs 10€ ({euro_pct} / {euro_b64})");
        assert_eq!(redactor.redact_str(&sample), sample);

        // "€-" has 2 scalar values (raw >= 2), while its compact form "€" has only 1 scalar value
        // (< 3 chars, and < 2 chars for compact base64) so "€-" is redacted but "€" is not.
        assert_eq!(
            redactor.redact_str("price €- and €"),
            "price [REDACTED:EURO_DASH] and €"
        );
    }

    #[test]
    fn strip_image_blocks_replaces_embedded_image_resources_case_insensitively() {
        let mut payload = json!({
            "content": [
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/screenshot.png",
                        "mimeType": "IMAGE/PNG",
                        "blob": "aW1hZ2UtZGF0YQ=="
                    }
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/diagram.svg",
                        "mimeType": "image/svg+xml",
                        "text": "<svg></svg>"
                    }
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/notes.txt",
                        "mimeType": "text/plain",
                        "text": "safe text"
                    }
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/data.json",
                        "mimeType": "application/json",
                        "text": "{\"ok\":true}"
                    }
                }
            ]
        });

        let stripped = strip_image_blocks(&mut payload);
        assert_eq!(stripped, 2);
        assert_eq!(
            payload["content"],
            json!([
                { "type": "text", "text": IMAGE_BLOCKED_NOTICE },
                { "type": "text", "text": IMAGE_BLOCKED_NOTICE },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/notes.txt",
                        "mimeType": "text/plain",
                        "text": "safe text"
                    }
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///tmp/data.json",
                        "mimeType": "application/json",
                        "text": "{\"ok\":true}"
                    }
                }
            ])
        );
    }

    #[test]
    fn leftmost_longest_prefers_longer_match() {
        let redactor = DlpRedactor::from_secrets(&[
            ("SHORT".to_string(), Zeroizing::new("middle".to_string())),
            (
                "LONG".to_string(),
                Zeroizing::new("prefix-middle-suffix".to_string()),
            ),
        ]);

        assert_eq!(
            redactor.redact_str("token=prefix-middle-suffix"),
            "token=[REDACTED:LONG]"
        );
    }
}
