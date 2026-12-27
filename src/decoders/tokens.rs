//! Tokens that only have to be read: [JSON Web Tokens](super::jwt_decoder) and Chrome's
//! [origin trial tokens](super::origin_trial_decoder), also with words around them or line breaks
//! inside.
//!
//! What such a token says is certain, because its layout can't come about by chance: a length that
//! fits, or a header and claims that are both JSON. So a search doesn't try anything else on one, and
//! a text that is about one ("Can you decode this?") isn't an answer because its words are English.

use std::ops::Range;

use super::xor_single_byte_decoder::decode_base64;
use super::{jwt_decoder, origin_trial_decoder};

/// The name of the decoder of JSON Web Tokens.
pub(crate) const JWT: &str = "JWT";

/// The name of the decoder of origin trial tokens.
pub(crate) const ORIGIN_TRIAL: &str = "Origin Trial Token";

/// The Base64 characters of an origin trial token before its JSON: 69 bytes.
const TRIAL_HEAD_CHARS: usize = 92;

/// The bytes before the JSON of an origin trial token.
const TRIAL_HEAD_BYTES: usize = 69;

/// Longer JSON than this isn't looked for in an origin trial token (Chromium refuses it).
const MAX_TRIAL_JSON: usize = 4096;

/// How many places of a text are tried as the start of a JSON Web Token. Each may be read to the end
/// of the text.
const MAX_JWT_STARTS: usize = 64;

/// Lines that are shorter than this weren't broken by a program.
const MIN_LINE: usize = 40;

/// The marks that a token can be between: quotes, brackets and the tags of HTML.
const MARKS: [(char, char); 9] = [
    ('"', '"'),
    ('\'', '\''),
    ('`', '`'),
    ('\u{201c}', '\u{201d}'),
    ('\u{2018}', '\u{2019}'),
    ('(', ')'),
    ('[', ']'),
    ('<', '>'),
    ('>', '<'),
];

/// A token in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    /// The decoder that reads it, [`JWT`] or [`ORIGIN_TRIAL`].
    pub(crate) decoder: &'static str,
    /// The token, without the whitespace that was in it.
    pub(crate) text: String,
    /// Where it is in the text, in bytes.
    pub(crate) range: Range<usize>,
}

/// Whether `decoder` reads tokens.
pub(crate) fn is_reader(decoder: &str) -> bool {
    matches!(decoder, JWT | ORIGIN_TRIAL)
}

/// The decoder that reads `text`, if that is a token, or a [text about one](only_token).
pub(crate) fn reader_of(text: &str) -> Option<&'static str> {
    if jwt_decoder::is_jwt(text) {
        Some(JWT)
    } else if origin_trial_decoder::parse(text).is_some() {
        Some(ORIGIN_TRIAL)
    } else {
        only_token(text).map(|token| token.decoder)
    }
}

/// The token that `text` is about: the only one in it, if everything around it is no longer than it is.
/// In a longer text, such as a log, a token is one thing among others, which
/// [`extract`](crate::agent::extract) finds.
pub(crate) fn only_token(text: &str) -> Option<Token> {
    let mut tokens = find(text).into_iter();
    let (token, None) = (tokens.next()?, tokens.next()) else {
        return None;
    };
    let around = [&text[..token.range.start], &text[token.range.end..]];
    let visible = |text: &&str| text.chars().filter(|c| !c.is_whitespace()).count();
    (around.iter().map(visible).sum::<usize>() <= token.text.len()).then_some(token)
}

/// The tokens in `text`, in order.
pub(crate) fn find(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    if !has_encoded_json(text) {
        return tokens;
    }
    let bytes = text.as_bytes();
    let mut jwt_starts = 0;
    let mut at = 0;
    while at < bytes.len() {
        let before = at.checked_sub(1).map(|before| bytes[before]);
        let token = match bytes[at] {
            _ if before.is_some_and(is_base64) => None,
            b'A' => origin_trial_at(text, at),
            b'e' if before != Some(b'.') && jwt_starts < MAX_JWT_STARTS => {
                let is_start = Visible::from(bytes, at).map(|(_, b)| b).take(3).eq(*b"eyJ");
                jwt_starts += usize::from(is_start);
                is_start.then(|| jwt_at(text, at)).flatten()
            }
            _ => None,
        };
        at = token.as_ref().map_or(at + 1, |token| token.range.end);
        tokens.extend(token);
    }
    tokens
}

/// Whether `text` has Base64 of `{"` in it, which both kinds of tokens have. It is asked of every text
/// of a search, and hardly any has it.
fn has_encoded_json(text: &str) -> bool {
    let mut last = [0; 2];
    Visible::from(text.as_bytes(), 0).any(|(_, byte)| {
        let is_found = last == *b"ey" && byte == b'J';
        last = [last[1], byte];
        is_found
    })
}

/// The bytes of a text that aren't whitespace, with their places.
struct Visible<'a> {
    /// The text.
    bytes: &'a [u8],
    /// The next place.
    at: usize,
}

impl<'a> Visible<'a> {
    /// Those of `bytes` from the place `at` on.
    fn from(bytes: &'a [u8], at: usize) -> Self {
        Visible { bytes, at }
    }
}

impl Iterator for Visible<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<(usize, u8)> {
        while let Some(&byte) = self.bytes.get(self.at) {
            self.at += 1;
            if !byte.is_ascii_whitespace() {
                return Some((self.at - 1, byte));
            }
        }
        None
    }
}

/// Whether `byte` is a digit of Base64, of either alphabet.
fn is_base64(byte: u8) -> bool {
    is_base64url(byte) || matches!(byte, b'+' | b'/')
}

/// Whether `byte` is a digit of URL-safe Base64.
fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

/// The origin trial token that starts at `start`. It says how long it is, so words behind it aren't
/// taken for a part of it.
fn origin_trial_at(text: &str, start: usize) -> Option<Token> {
    let bytes = text.as_bytes();
    let digits = || Visible::from(bytes, start).take_while(|&(_, byte)| is_base64(byte));
    let head: String = digits()
        .take(TRIAL_HEAD_CHARS)
        .map(|(_, byte)| char::from(byte))
        .collect();
    if head.len() < TRIAL_HEAD_CHARS {
        return None;
    }
    let head = decode_base64(&head)?;
    let length = u32::from_be_bytes(*head.last_chunk()?) as usize;
    if !(2..=MAX_TRIAL_JSON).contains(&length) {
        return None;
    }
    let count = ((TRIAL_HEAD_BYTES + length) * 4).div_ceil(3);
    let (places, token): (Vec<usize>, Vec<u8>) = digits().take(count).unzip();
    let mut end = places.last()? + 1;
    if token.len() < count || bytes.get(end).copied().is_some_and(is_base64) {
        return None;
    }
    end += bytes[end..]
        .iter()
        .take(2)
        .take_while(|&&b| b == b'=')
        .count();
    let token = String::from_utf8(token).ok()?;
    origin_trial_decoder::parse(&token)?;
    Some(Token {
        decoder: ORIGIN_TRIAL,
        text: token,
        range: start..end,
    })
}

/// The JSON Web Token that starts at `start`.
fn jwt_at(text: &str, start: usize) -> Option<Token> {
    let bytes = text.as_bytes();
    let mut token = String::new();
    let mut dots = 0;
    let mut end = start;
    for (at, byte) in Visible::from(bytes, start) {
        if !is_base64url(byte) && !matches!(byte, b'.' | b'=') {
            return None;
        }
        token.push(char::from(byte));
        end = at + 1;
        dots += usize::from(byte == b'.');
        if dots == 2 {
            break;
        }
    }
    if dots < 2 {
        return None;
    }
    let signature = &text[end..signature_end(text, start, end)];
    end += signature.len();
    // Not a part of something else, such as the five parts of an encrypted token
    let after = &bytes[end..];
    let goes_on = match after {
        [b'.', next, ..] => is_base64url(*next),
        [next, ..] => is_base64(*next),
        [] => false,
    };
    token.extend(signature.chars().filter(|c| !c.is_ascii_whitespace()));
    (!goes_on && jwt_decoder::is_jwt(&token)).then_some(Token {
        decoder: JWT,
        text: token,
        range: start..end,
    })
}

/// Where the signature ends that starts at `from`, of the token of `text` that starts at `start`. It
/// goes on after a line break if a program broke the line, and not if a word follows.
fn signature_end(text: &str, start: usize, from: usize) -> usize {
    let bytes = text.as_bytes();
    let mut line = text[start..from]
        .rfind('\n')
        .map_or(start, |at| start + at + 1);
    let run = |from: usize| {
        let digits = bytes[from..].iter();
        from + digits
            .take_while(|&&b| is_base64url(b) || b == b'=')
            .count()
    };
    let mut end = run(from);
    while end - line >= MIN_LINE {
        let line_break = match &bytes[end..] {
            [b'\r', b'\n', ..] => 2,
            [b'\n', ..] => 1,
            _ => break,
        };
        let next = end + line_break;
        let next_end = run(next);
        let is_alone = text[next_end..]
            .chars()
            .next()
            .is_none_or(|c| c.is_ascii_whitespace() || closes(&text[..start], c));
        if !is_alone || is_word(&text[next..next_end]) {
            break;
        }
        (line, end) = (next, next_end);
    }
    end
}

/// Whether `mark` ends what a mark in `before` began, as the second quote does.
fn closes(before: &str, mark: char) -> bool {
    MARKS
        .iter()
        .any(|&(open, close)| close == mark && before.contains(open))
}

/// Whether `run` could be a word: nothing but letters, with no capital after the first.
fn is_word(run: &str) -> bool {
    run.bytes().all(|b| b.is_ascii_alphabetic())
        && !run.bytes().skip(1).any(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    use base64::Engine as _;

    /// An origin trial token with a made-up signature.
    fn trial(json: &str) -> String {
        let mut bytes = vec![3];
        bytes.extend((0..64u8).map(|i| i.wrapping_mul(73) ^ 0xa5));
        bytes.extend((json.len() as u32).to_be_bytes());
        bytes.extend(json.as_bytes());
        STANDARD.encode(bytes)
    }

    /// Origin trial tokens with two, one and no `=` at the end.
    fn trials() -> [String; 3] {
        ["A", "AB", "ABC"].map(|name| {
            trial(&format!(
                r#"{{"origin":"https://a.example","feature":"{name}","expiry":1}}"#
            ))
        })
    }

    /// A JSON Web Token whose signature has `bytes` bytes.
    fn jwt(bytes: u8) -> String {
        let signature: Vec<u8> = (0..bytes).map(|i| i.wrapping_mul(73) ^ 0xa5).collect();
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(r#"{"user":"sam","role":"admin"}"#),
            URL_SAFE_NO_PAD.encode(signature)
        )
    }

    /// `text` in lines of `width` characters.
    fn wrapped(text: &str, width: usize) -> String {
        let lines: Vec<&str> = (0..text.len())
            .step_by(width)
            .map(|start| &text[start..text.len().min(start + width)])
            .collect();
        lines.join("\n")
    }

    /// Asserts that `text` is about the token `token`.
    fn assert_found(text: &str, token: &str) {
        let found = only_token(text).unwrap_or_else(|| panic!("nothing in {text:?}"));
        let bare = |text: &str| text.trim_end_matches('=').to_string();
        assert_eq!(bare(&found.text), bare(token), "{text:?}");
        let there: String = text[found.range].split_whitespace().collect();
        assert_eq!(there, token, "{text:?}");
        assert_eq!(reader_of(text), Some(found.decoder));
    }

    #[test]
    fn a_token_is_found_between_words() {
        for token in trials().into_iter().chain([jwt(32), jwt(0)]) {
            for text in [
                token.clone(),
                format!("{token}\n\nCan u decode this"),
                format!("Can u decode this {token}"),
                format!("Can u decode this\r\n\r\n{token}\r\n"),
                format!("As Alice says: \"{token}\"."),
                format!("`{token}`"),
                format!("Origin-Trial: {token}"),
                format!("<meta http-equiv=\"origin-trial\" content=\"{token}\">"),
                format!("token={token}&x=1"),
                format!("\u{1f511} {token} \u{1f511}"),
            ] {
                assert_found(&text, &token);
            }
        }
    }

    #[test]
    fn a_token_is_found_with_whitespace_in_it() {
        for token in trials().into_iter().chain([jwt(32), jwt(255)]) {
            for width in [64, 76] {
                let lines = wrapped(&token, width);
                assert_found(&lines, &token);
                assert_found(&lines.replace('\n', "\r\n"), &token);
                assert_found(&format!("{lines}\n\nCan u decode this"), &token);
                assert_found(&format!("Can u decode this\n{lines}\nthanks"), &token);
            }
        }
        // At every place of what says how to read it
        for token in trials() {
            for at in 1..token.trim_end_matches('=').len() {
                for space in [" ", "\n", "\r\n"] {
                    let (start, end) = token.split_at(at);
                    assert_found(&format!("{start}{space}{end}"), &token);
                }
            }
        }
        let token = jwt(32);
        for at in 1..token.rfind('.').unwrap() {
            let (start, end) = token.split_at(at);
            assert_found(&format!("{start}\n{end}"), &token);
        }
    }

    #[test]
    fn a_token_between_marks_is_found_with_a_line_break_in_its_signature() {
        for token in [jwt(32), jwt(64), jwt(255)] {
            let signature = token.rfind('.').unwrap() + 1;
            for at in signature..token.len() {
                // A few letters in a line of their own could be a word
                if is_word(&token[at..]) {
                    continue;
                }
                let (start, end) = token.split_at(at);
                for lines in [format!("{start}\n{end}"), format!("{start}\r\n{end}")] {
                    for text in [
                        format!("\"{lines}\""),
                        format!("'{lines}'"),
                        format!("`{lines}`"),
                        format!("\u{201c}{lines}\u{201d}"),
                        format!("\u{2018}{lines}\u{2019}"),
                        format!("({lines})"),
                        format!("[{lines}]"),
                        format!("<{lines}>"),
                        format!("<jwt>{lines}</jwt>"),
                        format!("As Alice says: \"{lines}\"."),
                        format!("\"Authorization: Bearer {lines}\""),
                        format!("\"{lines}\"\n\nCan u decode this"),
                    ] {
                        assert_found(&text, &token);
                    }
                }
            }
            for width in [64, 76] {
                assert_found(&format!("\"{}\"", wrapped(&token, width)), &token);
            }
        }
    }

    #[test]
    fn what_follows_a_token_isnt_a_part_of_its_signature() {
        let token = jwt(32);
        for text in [
            format!("{token}\nUser-1: sam"),
            format!("{token}\nUser-1\""),
            format!("\"{token}\nUser-1: sam\""),
            format!("\"{token}\"\nUser-1\""),
            format!("\"{token}\nthanks\""),
        ] {
            assert_eq!(only_token(&text).unwrap().text, token, "{text:?}");
        }
    }

    #[test]
    fn a_token_among_other_things_isnt_what_a_text_is_about() {
        let token = jwt(32);
        let long = "The gateway wrote this to its log before it stopped. ".repeat(6);
        let text = format!("{long}{token}");
        assert_eq!(find(&text).len(), 1);
        assert_eq!(only_token(&text), None);
        let two = format!("{token}, {}", trials()[0]);
        assert_eq!(find(&two).len(), 2);
        assert_eq!(only_token(&two), None);
    }

    #[test]
    fn what_isnt_a_token_isnt_found() {
        let [token, ..] = trials();
        let jwt = jwt(32);
        let encrypted = format!("{jwt}.c2ln.c2ln");
        for text in [
            "",
            "eyJ",
            "eyJ.eyJ.eyJ",
            "As far as Alice knows, all of eyJ is about Base64.",
            // A part of something longer
            &format!("x{token}"),
            &format!("{}AAAA", trials()[2]),
            &format!("{jwt}/x"),
            &encrypted,
            // Cut short
            &token[..token.len() - 8],
            &jwt[..jwt.rfind('.').unwrap()],
            // Base64 of JSON that isn't in a token
            &STANDARD_NO_PAD.encode(r#"{"user":"sam","role":"admin","padding":"to be long"}"#),
        ] {
            assert_eq!(find(text), [], "{text:?}");
            assert_eq!(reader_of(text), None, "{text:?}");
        }
        // It ends, however many starts there are
        assert_eq!(find(&"eyJ ".repeat(50_000)), []);
        assert_eq!(find(&format!("{}eyJ", "Az ".repeat(50_000))), []);
    }
}
