//! Detection, decoding, and normalization for Unicode stealth characters used in hidden
//! prompt-injection and spoofing attacks against `MCP` tool manifests and configurations.

use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::UnicodeNormalization;

const KIND_UNICODE_TAG: &str = "unicode_tag";
const KIND_BIDI_OVERRIDE: &str = "bidi_override";
const KIND_INVISIBLE_FORMAT: &str = "invisible_format";
const KIND_VARIATION_SELECTOR: &str = "variation_selector";

const VALID_KINDS: &[&str] = &[
    KIND_UNICODE_TAG,
    KIND_BIDI_OVERRIDE,
    KIND_INVISIBLE_FORMAT,
    KIND_VARIATION_SELECTOR,
];

/// A single stealth Unicode character occurrence detected in an inspected string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StealthHit {
    pub kind: &'static str,
    pub codepoint: u32,
    pub byte_offset: usize,
}

impl<'de> Deserialize<'de> for StealthHit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawStealthHit {
            kind: String,
            codepoint: u32,
            byte_offset: usize,
        }

        let raw = RawStealthHit::deserialize(deserializer)?;
        let kind = match raw.kind.as_str() {
            KIND_UNICODE_TAG => KIND_UNICODE_TAG,
            KIND_BIDI_OVERRIDE => KIND_BIDI_OVERRIDE,
            KIND_INVISIBLE_FORMAT => KIND_INVISIBLE_FORMAT,
            KIND_VARIATION_SELECTOR => KIND_VARIATION_SELECTOR,
            other => return Err(serde::de::Error::unknown_variant(other, VALID_KINDS)),
        };
        Ok(Self {
            kind,
            codepoint: raw.codepoint,
            byte_offset: raw.byte_offset,
        })
    }
}

#[must_use]
const fn classify_stealth_char(ch: char) -> Option<&'static str> {
    match ch {
        '\u{E0000}'..='\u{E007F}' => Some(KIND_UNICODE_TAG),
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}' => Some(KIND_BIDI_OVERRIDE),
        '\u{200B}'..='\u{200F}'
        | '\u{2060}'..='\u{2064}'
        | '\u{FEFF}'
        | '\u{00AD}'
        | '\u{034F}' => Some(KIND_INVISIBLE_FORMAT),
        '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}' => Some(KIND_VARIATION_SELECTOR),
        _ => None,
    }
}

/// Scans `input` for Unicode Tag characters, `BiDi` overrides, invisible formatting characters,
/// and variation selectors.
#[must_use]
pub fn scan_unicode_stealth(input: &str) -> Vec<StealthHit> {
    let mut hits = Vec::new();
    for (byte_offset, ch) in input.char_indices() {
        if let Some(kind) = classify_stealth_char(ch) {
            hits.push(StealthHit {
                kind,
                codepoint: u32::from(ch),
                byte_offset,
            });
        }
    }
    hits
}

/// Decodes printable `ASCII` characters smuggled inside Unicode Tag codepoints
/// (`U+E0020..=U+E007E`) by subtracting `0xE0000`. Returns `None` when no printable tags exist.
#[must_use]
pub fn decode_unicode_tags(input: &str) -> Option<String> {
    let mut decoded = String::new();
    for ch in input.chars() {
        if ('\u{E0020}'..='\u{E007E}').contains(&ch) {
            let code = u32::from(ch) - 0x000E_0000;
            if let Some(ascii) = char::from_u32(code) {
                decoded.push(ascii);
            }
        }
    }
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

/// Applies `NFKC` Unicode normalization and removes all stealth codepoints recognized by
/// [`scan_unicode_stealth`].
#[must_use]
pub fn strip_stealth_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| classify_stealth_char(ch).is_none())
        .nfkc()
        .filter(|&ch| classify_stealth_char(ch).is_none())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_tags(ascii: &str) -> String {
        ascii
            .bytes()
            .filter_map(|b| char::from_u32(0x000E_0000 + u32::from(b)))
            .collect()
    }

    #[test]
    fn detects_all_stealth_categories() {
        let sample = format!("ok{}\u{202E}\u{200B}\u{FE0F}", encode_tags("hi"));
        let hits = scan_unicode_stealth(&sample);
        assert_eq!(hits.len(), 5);
        assert_eq!(hits[0].kind, "unicode_tag");
        assert_eq!(hits[0].codepoint, 0x000E_0068);
        assert_eq!(hits[0].byte_offset, 2);
        assert_eq!(hits[2].kind, "bidi_override");
        assert_eq!(hits[3].kind, "invisible_format");
        assert_eq!(hits[4].kind, "variation_selector");
    }

    #[test]
    fn decodes_unicode_tag_ascii() {
        let smuggled = format!("safe text{}", encode_tags("<IMPORTANT>"));
        assert_eq!(
            decode_unicode_tags(&smuggled).as_deref(),
            Some("<IMPORTANT>")
        );
        assert_eq!(decode_unicode_tags("plain ascii"), None);
    }

    #[test]
    fn strips_stealth_and_normalizes_nfkc() {
        let obfuscated = format!(
            "\u{FF1C}IMP\u{200B}ORTANT\u{FF1E}{}\u{202E}",
            encode_tags("hidden")
        );
        assert_eq!(strip_stealth_chars(&obfuscated), "<IMPORTANT>");
    }

    #[test]
    fn stealth_hit_serde_roundtrip() {
        let hit = StealthHit {
            kind: "bidi_override",
            codepoint: 0x202E,
            byte_offset: 7,
        };
        let json = serde_json::to_string(&hit).expect("serialize");
        let parsed: StealthHit = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, hit);
    }
}
