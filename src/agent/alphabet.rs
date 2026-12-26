//! Is this string the alphabet of an encoding, rather than something encoded with it?
//!
//! A text that has each of the 58 characters of Base58 exactly once is the alphabet of a
//! Base58 variant. It decodes to bytes that mean nothing, because it is the key to other
//! texts and not a message.
//!
//! ```
//! use ciphey::agent::alphabet::encoding_alphabet;
//!
//! let found = encoding_alphabet("Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw").unwrap();
//! assert_eq!(found.encoding, "Base58");
//! assert_eq!(
//!     found.order.as_deref(),
//!     Some("every 21st character of the usual order, starting at J")
//! );
//! assert_eq!(encoding_alphabet("aGVsbG8gd29ybGQ="), None);
//! ```

use serde::{Deserialize, Serialize};

/// The alphabet of an encoding, which [`encoding_alphabet`] recognised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct EncodingAlphabet {
    /// The encoding it belongs to: `Base32`, `Base36`, `Base58`, `Base62`, `Base64` or
    /// `Base64url`.
    pub encoding: String,
    /// How the characters are ordered, such as "every 21st character of the usual order,
    /// starting at J". Null if they follow no simple rule.
    pub order: Option<String>,
}

/// What the order that an encoding normally uses is called.
const USUAL: &str = "the usual order";

/// An encoding and the orders its characters are known in, each with its name.
type Family = (&'static str, &'static [(&'static str, &'static str)]);

/// The encodings whose alphabets are recognised. No two have the same characters.
const FAMILIES: &[Family] = &[
    ("Base32", &[(USUAL, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")]),
    ("Base36", &[(USUAL, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")]),
    (
        "Base58",
        &[
            (
                USUAL,
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
            ),
            (
                "Flickr's order",
                "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
            ),
            (
                "Ripple's order",
                "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
            ),
        ],
    ),
    (
        "Base62",
        &[
            (
                USUAL,
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ),
            (
                "the order with small letters first",
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            ),
        ],
    ),
    (
        "Base64",
        &[(
            USUAL,
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        )],
    ),
    (
        "Base64url",
        &[(
            USUAL,
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        )],
    ),
];

/// The encoding whose alphabet `text` is, in any order: it has each of its characters
/// exactly once and nothing else. Whitespace around it is ignored, and so is one `=` at the
/// end, which Base32 and Base64 alphabets are often written with. Those without small
/// letters may be written in them.
///
/// Encoded data has this form by chance about once in 10^12 strings of 32 characters, and once in
/// 10^24 of 58.
pub fn encoding_alphabet(text: &str) -> Option<EncodingAlphabet> {
    let text = text.trim();
    let text = text.strip_suffix('=').unwrap_or(text);
    FAMILIES.iter().find_map(|(encoding, orders)| {
        let (_, usual) = orders.first()?;
        if text.len() != usual.len() {
            return None;
        }
        let has_small_letters = usual.bytes().any(|b| b.is_ascii_lowercase());
        let is_small = !text.bytes().any(|b| b.is_ascii_uppercase());
        let characters = if is_small && !has_small_letters {
            text.to_ascii_uppercase()
        } else {
            text.to_string()
        };
        // As long as the alphabet and nothing missing: each character is there once
        if !usual.chars().all(|c| characters.contains(c)) {
            return None;
        }
        let named = orders.iter().find(|(_, order)| *order == characters);
        let order = match named {
            Some((name, _)) => Some((*name).to_string()),
            None => orders
                .iter()
                .find_map(|(name, order)| steps(&characters, name, order)),
        };
        Some(EncodingAlphabet {
            encoding: (*encoding).to_string(),
            order,
        })
    })
}

impl EncodingAlphabet {
    /// Whether it is the alphabet as the encoding normally uses it.
    pub fn is_usual(&self) -> bool {
        self.order.as_deref() == Some(USUAL)
    }

    /// What it is: "Base58 alphabet" or "Base58 alphabet in another order".
    pub fn name(&self) -> String {
        let order = if self.is_usual() {
            ""
        } else {
            " in another order"
        };
        format!("{} alphabet{order}", self.encoding)
    }

    /// What it is and what that means, in sentences.
    pub fn explanation(&self) -> String {
        let order = match &self.order {
            _ if self.is_usual() => String::new(),
            Some(order) => format!(": {order}"),
            None => ", without a simple rule".to_string(),
        };
        format!(
            "This is the {}{order}. It has each character once, so it isn't an encoded message but \
             the key to messages written with it.",
            self.name()
        )
    }
}

/// How `characters` are made from `order`, called `name`, if they are taken from it at a
/// constant distance, going round at its ends. Both have the same characters.
fn steps(characters: &str, name: &str, order: &str) -> Option<String> {
    let length = order.len();
    let places: Vec<usize> = characters
        .chars()
        .map(|c| order.find(c))
        .collect::<Option<_>>()?;
    let distance = |from: usize, to: usize| (to + length - from) % length;
    let step = distance(*places.first()?, *places.get(1)?);
    let is_constant = places
        .iter()
        .zip(places.iter().skip(1))
        .all(|(&from, &to)| distance(from, to) == step);
    if !is_constant {
        return None;
    }
    let (step, backwards) = if step > length / 2 {
        (length - step, " backwards")
    } else {
        (step, "")
    };
    let every = if step == 1 {
        String::new()
    } else {
        format!("every {} character of ", ordinal(step))
    };
    let start = characters.chars().next()?;
    Some(format!("{every}{name}{backwards}, starting at {start}"))
}

/// `21st` for 21.
fn ordinal(number: usize) -> String {
    let ending = match (number % 10, number % 100) {
        (_, 11..=13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{number}{ending}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sent to the Discord bot, which had no answer.
    const FROM_DISCORD: &str = "Jf2Pk7UqCZvHe1Nj6TpBYuGdzMi5SoAXtFcyLh4Rn9WsEbxKg3Qm8VrDaw";

    /// The encoding and order that `text` is recognised as.
    fn found(text: &str) -> Option<(String, Option<String>)> {
        encoding_alphabet(text).map(|found| (found.encoding, found.order))
    }

    /// `order` with every `step`th character from `start` on, going round at the end.
    fn stepped(order: &str, start: usize, step: usize) -> String {
        let characters: Vec<char> = order.chars().collect();
        (0..characters.len())
            .map(|i| characters[(start + i * step) % characters.len()])
            .collect()
    }

    #[test]
    fn the_input_from_discord_is_a_base58_alphabet() {
        let alphabet = encoding_alphabet(FROM_DISCORD).unwrap();
        assert_eq!(alphabet.name(), "Base58 alphabet in another order");
        assert_eq!(
            alphabet.explanation(),
            "This is the Base58 alphabet in another order: every 21st character of the usual order, \
             starting at J. It has each character once, so it isn't an encoded message but the key \
             to messages written with it."
        );
        // It is what the rule says it is
        let (_, usual) = FAMILIES[2].1[0];
        assert_eq!(stepped(usual, 17, 21), FROM_DISCORD);
        assert_eq!(
            encoding_alphabet(&format!(" {FROM_DISCORD}\n")),
            Some(alphabet)
        );
    }

    #[test]
    fn known_orders_have_names() {
        for (encoding, orders) in FAMILIES {
            for (name, order) in *orders {
                let expected = Some((encoding.to_string(), Some(name.to_string())));
                assert_eq!(found(order), expected, "{order}");
            }
        }
        let usual = encoding_alphabet(FAMILIES[2].1[0].1).unwrap();
        assert_eq!(usual.name(), "Base58 alphabet");
        assert!(usual
            .explanation()
            .starts_with("This is the Base58 alphabet. It has"));
        // As it is often written: with the padding, and Base32 in small letters
        let base64 = FAMILIES[4].1[0].1;
        assert_eq!(found(&format!("{base64}=")), found(base64));
        let base32 = FAMILIES[0].1[0].1;
        assert_eq!(found(&base32.to_lowercase()), found(base32));
    }

    #[test]
    fn orders_with_a_rule_say_it() {
        let base64 = FAMILIES[4].1[0].1;
        for (start, step, expected) in [
            (26, 1, "the usual order, starting at a"),
            (63, 63, "the usual order backwards, starting at /"),
            (
                0,
                3,
                "every 3rd character of the usual order, starting at A",
            ),
            (
                1,
                11,
                "every 11th character of the usual order, starting at B",
            ),
            (
                0,
                61,
                "every 3rd character of the usual order backwards, starting at A",
            ),
        ] {
            let order = encoding_alphabet(&stepped(base64, start, step)).unwrap();
            assert_eq!(order.order.as_deref(), Some(expected));
        }
        // Two characters changed places
        let swapped = base64.replacen("AB", "BA", 1);
        let shuffled = encoding_alphabet(&swapped).unwrap();
        assert_eq!(shuffled.order, None);
        assert!(shuffled
            .explanation()
            .contains("in another order, without a simple rule."));
    }

    #[test]
    fn other_texts_are_no_alphabet() {
        let last_twice = FROM_DISCORD.replace("aw", "ww");
        let mixed_case = FAMILIES[0].1[0].1.replace('A', "a");
        let long = FROM_DISCORD.repeat(2_000);
        for text in [
            "",
            " ",
            "=",
            "\0",
            "é",
            "a",
            &FROM_DISCORD[1..],
            &last_twice,
            &mixed_case,
            &long,
            // As many bytes as Base32 and Base64 have characters
            &"🔑".repeat(8),
            &"é".repeat(32),
            "5f4dcc3b5aa765d61d8327deb882cf99",
            // A Bitcoin address, and Base58 of a sentence
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "2NEpo7TZRRrLZSi2U2FKKtaXsnhqDGSM6cCP4XMyJhoGNRZu5eYFZxGjVN",
        ] {
            assert_eq!(encoding_alphabet(text), None, "{text:.40}");
        }
    }
}
