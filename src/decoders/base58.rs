//! What the Bitcoin, Flickr and Ripple Base58 decoders share: a length cap and the decoding
//! itself. Monero's Base58 is written in blocks, so its decoder has neither problem nor cap.

/// The longest input the Base58 decoders try, in bytes.
///
/// Base58 has no fixed block size, so decoding is a big-number base conversion and takes
/// quadratic time in the length of the input: 1 MB took about 210 s, and the search waits
/// for running decoders when it times out
/// ([#1138](https://github.com/bee-san/Ciphey/issues/1138)). Base58 in practice is
/// addresses and keys of a few dozen characters; 4,096 characters decode in a few
/// milliseconds.
pub(crate) const MAX_CHARS: usize = 4_096;

/// `text` decoded from Base58 with `alphabet`, as lossy UTF-8, or `None` if it isn't
/// valid Base58 or is longer than [`MAX_CHARS`].
pub(crate) fn decode(text: &str, alphabet: &bs58::Alphabet) -> Option<String> {
    if text.len() > MAX_CHARS {
        return None;
    }
    let bytes = bs58::decode(text).with_alphabet(alphabet).into_vec().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::{decode, MAX_CHARS};

    #[test]
    fn decodes_short_input() {
        assert_eq!(
            decode("StV1DL6CwTryKyV", bs58::Alphabet::BITCOIN).as_deref(),
            Some("hello world")
        );
    }

    #[test]
    fn long_input_is_rejected_quickly() {
        // Valid Base58 in every alphabet; 1 MB used to take minutes per decoder
        let started = std::time::Instant::now();
        for alphabet in [
            bs58::Alphabet::BITCOIN,
            bs58::Alphabet::FLICKR,
            bs58::Alphabet::RIPPLE,
        ] {
            assert_eq!(decode(&"a".repeat(1_000_000), alphabet), None);
            assert!(decode(&"a".repeat(MAX_CHARS), alphabet).is_some());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }
}
