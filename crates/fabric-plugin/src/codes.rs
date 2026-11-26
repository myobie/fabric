//! Fabric's stable error codes in text (docs/errors.md): a reason that crosses
//! the wire or reaches stderr starts with `fabric:<code> `, so a program can
//! read the code and a person the sentence.

/// `fabric:<code> <text>`.
pub fn reason(code: &str, text: &str) -> String {
    format!("fabric:{code} {text}")
}

/// The first code a text carries, if any.
pub fn code_in_text(text: &str) -> Option<&str> {
    text.split_whitespace().find_map(|word| {
        word.strip_prefix("fabric:").filter(|code| {
            !code.is_empty()
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
    })
}

/// The text without its `fabric:<code>` tokens.
pub fn without_tokens(text: &str) -> String {
    text.split(' ')
        .filter(|word| code_in_text(word).is_none())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_reads_back() {
        let line = reason("spawn_failed", "no such program");
        assert_eq!(code_in_text(&line), Some("spawn_failed"));
        assert_eq!(without_tokens(&line), "no such program");
        assert_eq!(code_in_text("plain words"), None);
    }
}
