//! Deterministic local redaction with hard input/output caps.

use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;

use crate::sensitivity::Level;

/// Max characters of input text the tool will read.
pub const MAX_INPUT_CHARS: usize = 8_000;
/// Max characters of redacted text returned.
pub const MAX_OUTPUT_CHARS: usize = 8_000;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b").expect("email")
});
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    )
    .expect("uuid")
});
static MONEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:€|eur|usd|\$)\s?\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?|\b\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?\s?(?:€|eur|usd)\b",
    )
    .expect("money")
});
/// Simple phone-like spans (intl prefix or spaced digit groups). Not a full validator.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:\+\d{1,3}[\s\-.]?)?
        (?:\(?\d{2,4}\)?[\s\-.]?)?
        \d{3,4}[\s\-.]?\d{3,4}
        (?:[\s\-.]?\d{2,4})?
        ",
    )
    .expect("phone")
});

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub emails: usize,
    pub phones: usize,
    pub amounts: usize,
    pub uuids: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn count_replace(re: &Regex, text: &str, placeholder: &str) -> (String, usize) {
    let n = re.find_iter(text).count();
    (re.replace_all(text, placeholder).into_owned(), n)
}

/// Redact sensitive spans under the host ceiling. Truncates long input first.
pub fn redact_text(text: &str, ceiling: Level) -> Redacted {
    let mut note = None;
    let slice = match text.char_indices().nth(MAX_INPUT_CHARS) {
        None => text,
        Some((end, _)) => {
            note = Some(format!(
                "input truncated to {MAX_INPUT_CHARS} characters before redact"
            ));
            &text[..end]
        }
    };

    // UUIDs before phones: the phone regex can eat digit runs inside UUID tokens.
    let (mut out, emails) = count_replace(&EMAIL, slice, "[EMAIL]");
    let uuids = if ceiling.mask_uuids() {
        let (next, n) = count_replace(&UUID, &out, "[UUID]");
        out = next;
        n
    } else {
        0
    };
    let (next, phones) = count_replace(&PHONE, &out, "[PHONE]");
    out = next;
    let (next, amounts) = count_replace(&MONEY, &out, "[AMOUNT]");
    out = next;

    if out.chars().count() > MAX_OUTPUT_CHARS {
        let end = out
            .char_indices()
            .nth(MAX_OUTPUT_CHARS)
            .map(|(i, _)| i)
            .unwrap_or(out.len());
        out.truncate(end);
        let trim = format!("output truncated to {MAX_OUTPUT_CHARS} characters");
        note = Some(match note {
            Some(prev) => format!("{prev}; {trim}"),
            None => trim,
        });
    }

    Redacted {
        text: out,
        emails,
        phones,
        amounts,
        uuids,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_shapes_public() {
        let text =
            "Call jane@acme.com at +34 612 345 678; pay €1.250,50; id 8d6e1f0a-4a57-4c3b-9f0e-2b1c3d4e5f60";
        let r = redact_text(text, Level::Public);
        assert!(r.text.contains("[EMAIL]"));
        assert!(r.text.contains("[PHONE]") || r.phones >= 1);
        assert!(r.text.contains("[AMOUNT]"));
        assert!(r.text.contains("[UUID]"));
        assert!(!r.text.contains("jane@acme.com"));
        assert!(!r.text.contains("8d6e1f0a-4a57-4c3b-9f0e-2b1c3d4e5f60"));
    }

    #[test]
    fn public_masks_uuid_before_phone_digits() {
        // Digit-heavy UUID must not be partially eaten by the phone regex.
        let text = "id 550e8400-e29b-41d4-a716-446655440000";
        let r = redact_text(text, Level::Public);
        assert!(r.text.contains("[UUID]"));
        assert!(!r.text.contains("550e8400"));
        assert!(!r.text.contains("[PHONE]"));
        assert_eq!(r.uuids, 1);
    }

    #[test]
    fn internal_keeps_uuids() {
        let text = "ref 8d6e1f0a-4a57-4c3b-9f0e-2b1c3d4e5f60 and a@b.com";
        let r = redact_text(text, Level::Internal);
        assert!(r.text.contains("8d6e1f0a-4a57-4c3b-9f0e-2b1c3d4e5f60"));
        assert!(r.text.contains("[EMAIL]"));
        assert_eq!(r.uuids, 0);
    }

    #[test]
    fn truncates_huge_input() {
        let text = format!("x{} end@x.com", "a".repeat(MAX_INPUT_CHARS + 50));
        let r = redact_text(&text, Level::Internal);
        assert!(r.note.as_deref().unwrap_or("").contains("truncated"));
    }
}
