//! Bounded parsing of the persisted Stage 3 transcript.
//!
//! The transcript is stored as a JSON array of display-only [`Line`] values in
//! the encrypted crypto store. Loading it must fail closed on corrupt or
//! oversized data instead of silently falling back to an empty transcript.
#![forbid(unsafe_code)]

use indigo_view_model::{
    Line, MAX_VIEW_MODEL_BYTES, MAX_VIEW_MODEL_LINES, MAX_VIEW_MODEL_LINE_BYTES,
};

/// Maximum persisted transcript byte length (matches the view-model cap).
pub const MAX_TRANSCRIPT_BYTES: usize = MAX_VIEW_MODEL_BYTES;
/// Maximum persisted transcript line count (matches the view-model cap).
pub const MAX_TRANSCRIPT_LINES: usize = MAX_VIEW_MODEL_LINES;

/// Parse a persisted transcript. `None` (no transcript stored yet) yields an
/// empty transcript; a present transcript that exceeds the byte/line bounds or
/// fails to decode fails closed with a static reason instead of loading empty.
pub fn parse_persisted_transcript(raw: Option<&str>) -> Result<Vec<Line>, &'static str> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_TRANSCRIPT_BYTES {
        return Err("transcript_too_large");
    }
    let lines: Vec<Line> = serde_json::from_str(raw).map_err(|_| "transcript_corrupt")?;
    if lines.len() > MAX_TRANSCRIPT_LINES {
        return Err("transcript_too_many_lines");
    }
    if lines
        .iter()
        .any(|line| line.text.len() > MAX_VIEW_MODEL_LINE_BYTES)
    {
        return Err("transcript_line_too_large");
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use indigo_view_model::LineKind;

    #[test]
    fn missing_transcript_is_empty_but_corrupt_or_oversized_fails_closed() {
        assert!(parse_persisted_transcript(None).unwrap().is_empty());

        let valid = serde_json::to_string(&vec![Line::new("hello", LineKind::Incoming)]).unwrap();
        let parsed = parse_persisted_transcript(Some(&valid)).unwrap();
        assert_eq!(parsed, vec![Line::new("hello", LineKind::Incoming)]);

        assert_eq!(
            parse_persisted_transcript(Some("not json")).unwrap_err(),
            "transcript_corrupt"
        );
        assert_eq!(
            parse_persisted_transcript(Some(r#"{"not":"array"}"#)).unwrap_err(),
            "transcript_corrupt"
        );

        let too_many_lines: Vec<Line> = (0..=MAX_TRANSCRIPT_LINES)
            .map(|i| Line::new(format!("l{i}"), LineKind::System))
            .collect();
        let too_many_json = serde_json::to_string(&too_many_lines).unwrap();
        assert_eq!(
            parse_persisted_transcript(Some(&too_many_json)).unwrap_err(),
            "transcript_too_many_lines"
        );

        let oversized = format!("[\"{}\"]", "x".repeat(MAX_TRANSCRIPT_BYTES));
        assert_eq!(
            parse_persisted_transcript(Some(&oversized)).unwrap_err(),
            "transcript_too_large"
        );

        let long_line = serde_json::to_string(&vec![Line::new(
            "x".repeat(MAX_VIEW_MODEL_LINE_BYTES + 1),
            LineKind::Outgoing,
        )])
        .unwrap();
        assert_eq!(
            parse_persisted_transcript(Some(&long_line)).unwrap_err(),
            "transcript_line_too_large"
        );
    }
}
