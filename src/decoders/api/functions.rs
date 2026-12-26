//! One function per decoder, and the table [`decode_with`] and [`list_decoders`] read.
//!
//! To add a decoder, add an entry here. A test fails until every decoder in the search
//! has one.

use super::keys;
use super::{about, crack, Decoded, Entry};
use crate::decoders::a1z26_decoder::A1Z26Decoder;
use crate::decoders::aaencode_decoder::AAEncodeDecoder;
use crate::decoders::adfgx_decoder::AdfgxDecoder;
use crate::decoders::affine_decoder::AffineDecoder;
use crate::decoders::ascii85_decoder::Ascii85Decoder;
use crate::decoders::ascii_shift_decoder::AsciiShiftDecoder;
use crate::decoders::atbash_decoder::AtbashDecoder;
use crate::decoders::backslash_escape_decoder::BackslashEscapeDecoder;
use crate::decoders::baconian_decoder::BaconianDecoder;
use crate::decoders::base100_decoder::Base100Decoder;
use crate::decoders::base2048_decoder::Base2048Decoder;
use crate::decoders::base32768_decoder::Base32768Decoder;
use crate::decoders::base32_decoder::Base32Decoder;
use crate::decoders::base32_variants_decoder::Base32VariantsDecoder;
use crate::decoders::base36_decoder::Base36Decoder;
use crate::decoders::base45_decoder::Base45Decoder;
use crate::decoders::base58_bitcoin_decoder::Base58BitcoinDecoder;
use crate::decoders::base58_flickr_decoder::Base58FlickrDecoder;
use crate::decoders::base58_monero_decoder::Base58MoneroDecoder;
use crate::decoders::base58_ripple_decoder::Base58RippleDecoder;
use crate::decoders::base62_decoder::Base62Decoder;
use crate::decoders::base64_alt_decoder::Base64AltDecoder;
use crate::decoders::base64_decoder::Base64Decoder;
use crate::decoders::base65536_decoder::Base65536Decoder;
use crate::decoders::base69_decoder::Base69Decoder;
use crate::decoders::base85_decoder::Base85Decoder;
use crate::decoders::base91_decoder::Base91Decoder;
use crate::decoders::base92_decoder::Base92Decoder;
use crate::decoders::base_n_decoder::BaseNDecoder;
use crate::decoders::baudot_decoder::BaudotDecoder;
use crate::decoders::beaufort_decoder::BeaufortDecoder;
use crate::decoders::bech32_decoder::Bech32Decoder;
use crate::decoders::bifid_decoder::BifidDecoder;
use crate::decoders::big_integer_decoder::BigIntegerDecoder;
use crate::decoders::binary_decoder::BinaryDecoder;
use crate::decoders::bitwise_rotate_decoder::BitwiseRotateDecoder;
use crate::decoders::braille_decoder::BrailleDecoder;
use crate::decoders::brainfuck_dialects_decoder::BrainfuckDialectsDecoder;
use crate::decoders::brainfuck_interpreter::BrainfuckInterpreter;
use crate::decoders::bubble_babble_decoder::BubbleBabbleDecoder;
use crate::decoders::burrows_wheeler_decoder::BurrowsWheelerDecoder;
use crate::decoders::bzip2_decoder::Bzip2Decoder;
use crate::decoders::caesar_decoder::CaesarDecoder;
use crate::decoders::chuck_norris_decoder::ChuckNorrisDecoder;
use crate::decoders::cisco_type7_decoder::CiscoType7Decoder;
use crate::decoders::citrix_ctx1_decoder::CitrixCTX1Decoder;
use crate::decoders::columnar_transposition_decoder::ColumnarTranspositionDecoder;
use crate::decoders::core_socialist_values_decoder::CoreSocialistValuesDecoder;
use crate::decoders::decimal_decoder::DecimalDecoder;
use crate::decoders::dna_codon_decoder::DnaCodonDecoder;
use crate::decoders::dna_nucleotide_decoder::DnaNucleotideDecoder;
use crate::decoders::double_transposition_decoder::DoubleTranspositionDecoder;
use crate::decoders::dtmf_decoder::DtmfDecoder;
use crate::decoders::ebcdic_decoder::EbcdicDecoder;
use crate::decoders::four_square_decoder::FourSquareDecoder;
use crate::decoders::fractionated_morse_decoder::FractionatedMorseDecoder;
use crate::decoders::gzip_decoder::GzipDecoder;
use crate::decoders::hash_decoder::HashDecoder;
use crate::decoders::hexadecimal_decoder::HexadecimalDecoder;
use crate::decoders::hexdump_decoder::HexdumpDecoder;
use crate::decoders::hill_decoder::HillDecoder;
use crate::decoders::html_entity_decoder::HtmlEntityDecoder;
use crate::decoders::jjencode_decoder::JJEncodeDecoder;
use crate::decoders::jsfuck_decoder::JsFuckDecoder;
use crate::decoders::json_after_binary_decoder::JsonAfterBinaryDecoder;
use crate::decoders::jwt_decoder::JwtDecoder;
use crate::decoders::kenny_code_decoder::KennyCodeDecoder;
use crate::decoders::keyboard_layout_decoder::KeyboardLayoutDecoder;
use crate::decoders::keyboard_shift_decoder::KeyboardShiftDecoder;
use crate::decoders::leetspeak_decoder::LeetspeakDecoder;
use crate::decoders::lz4_decoder::Lz4Decoder;
use crate::decoders::lz_string_decoder::LzStringDecoder;
use crate::decoders::malbolge_decoder::MalbolgeDecoder;
use crate::decoders::manchester_decoder::ManchesterDecoder;
use crate::decoders::microsoft_script_decoder::MicrosoftScriptDecoder;
use crate::decoders::mime_encoded_word_decoder::MimeEncodedWordDecoder;
use crate::decoders::modhex_decoder::ModhexDecoder;
use crate::decoders::monoalphabetic_substitution_decoder::MonoalphabeticSubstitutionDecoder;
use crate::decoders::morbit_decoder::MorbitDecoder;
use crate::decoders::morse_code::MorseCodeDecoder;
use crate::decoders::multi_tap_decoder::MultiTapDecoder;
use crate::decoders::nato_phonetic_decoder::NatoPhoneticDecoder;
use crate::decoders::nihilist_substitution_decoder::NihilistSubstitutionDecoder;
use crate::decoders::null_cipher_decoder::NullCipherDecoder;
use crate::decoders::octal_decoder::OctalDecoder;
use crate::decoders::ook_decoder::OokDecoder;
use crate::decoders::origin_trial_decoder::OriginTrialDecoder;
use crate::decoders::periodic_table_decoder::PeriodicTableDecoder;
use crate::decoders::pig_latin_decoder::PigLatinDecoder;
use crate::decoders::playfair_decoder::PlayfairDecoder;
use crate::decoders::pollux_decoder::PolluxDecoder;
use crate::decoders::polybius_decoder::PolybiusDecoder;
use crate::decoders::porta_decoder::PortaDecoder;
use crate::decoders::punycode_decoder::PunycodeDecoder;
use crate::decoders::quoted_printable_decoder::QuotedPrintableDecoder;
use crate::decoders::railfence_decoder::RailfenceDecoder;
use crate::decoders::raw_deflate_decoder::RawDeflateDecoder;
use crate::decoders::redefence_decoder::RedefenceDecoder;
use crate::decoders::reverse_decoder::ReverseDecoder;
use crate::decoders::reverse_each_word_decoder::ReverseEachWordDecoder;
use crate::decoders::rot18_decoder::Rot18Decoder;
use crate::decoders::rot47_decoder::ROT47Decoder;
use crate::decoders::rot8000_decoder::ROT8000Decoder;
use crate::decoders::route_transposition_decoder::RouteTranspositionDecoder;
use crate::decoders::runic_decoder::RunicDecoder;
use crate::decoders::skip_decoder::SkipDecoder;
use crate::decoders::soundex_decoder::SoundexDecoder;
use crate::decoders::standard_galactic_alphabet_decoder::StandardGalacticAlphabetDecoder;
use crate::decoders::substitution_generic_decoder::SubstitutionGenericDecoder;
use crate::decoders::t9_decoder::T9Decoder;
use crate::decoders::tap_code_decoder::TapCodeDecoder;
use crate::decoders::trifid_decoder::TrifidDecoder;
use crate::decoders::trithemius_decoder::TrithemiusDecoder;
use crate::decoders::twin_hex_decoder::TwinHexDecoder;
use crate::decoders::two_square_decoder::TwoSquareDecoder;
use crate::decoders::unicode_escape_decoder::UnicodeEscapeDecoder;
use crate::decoders::unicode_fancy_text_decoder::UnicodeFancyTextDecoder;
use crate::decoders::upside_down_text_decoder::UpsideDownTextDecoder;
use crate::decoders::url_decoder::URLDecoder;
use crate::decoders::utf16_decoder::Utf16Decoder;
use crate::decoders::utf7_decoder::Utf7Decoder;
use crate::decoders::uuencode_decoder::UuencodeDecoder;
use crate::decoders::vigenere_autokey_decoder::VigenereAutokeyDecoder;
use crate::decoders::vigenere_decoder::VigenereDecoder;
use crate::decoders::whitespace_decoder::WhitespaceDecoder;
use crate::decoders::word_search_decoder::WordSearchDecoder;
use crate::decoders::xor_repeating_key_decoder::XorRepeatingKeyDecoder;
use crate::decoders::xor_single_byte_decoder::XorSingleByteDecoder;
use crate::decoders::xxencode_decoder::XxencodeDecoder;
use crate::decoders::xz_decoder::XzDecoder;
use crate::decoders::yenc_decoder::YencDecoder;
use crate::decoders::yunying_decoder::YunyingDecoder;
use crate::decoders::z85_decoder::Z85Decoder;
use crate::decoders::zalgo_text_decoder::ZalgoTextDecoder;
use crate::decoders::zero_width_decoder::ZeroWidthDecoder;
use crate::decoders::zlib_decoder::ZlibDecoder;
use crate::decoders::zstandard_decoder::ZstandardDecoder;

/// Defines `pub fn <function>(text: &str) -> Decoded` for each decoder, which decodes or
/// cracks `text` with it, and [`ENTRIES`], the table of all of them.
macro_rules! decoder_functions {
    ($(
        $(#[$attr:meta])*
        $function:ident: $decoder:ty, aliases [$($alias:literal),*], key $key:expr;
    )*) => {
        $(
            $(#[$attr])*
            pub fn $function(text: &str) -> Decoded {
                crack::<$decoder>(text)
            }
        )*

        /// Every decoder, in the order [`list_decoders`](super::list_decoders) lists them.
        pub(super) static ENTRIES: &[Entry] = &[$(
            Entry {
                function: stringify!($function),
                aliases: &[$($alias),*],
                about: about::<$decoder>,
                crack: $function,
                key: $key,
            },
        )*];
    };
}

decoder_functions! {
    /// Decodes A1Z26, letters written as their place in the alphabet.
    ///
    /// ```
    /// let decoded = ciphey::decoders::a1z26("8 5 12 12 15");
    /// assert_eq!(decoded.candidates[0].text, "HELLO");
    /// ```
    a1z26: A1Z26Decoder, aliases [], key None;

    /// Decodes AAEncode, JavaScript written as Japanese-style emoticons, back to its
    /// source. A program starts `ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻` and ends `('_');`. Nothing is run:
    /// the escapes in the program are read straight back.
    ///
    /// ```
    /// // aaencode("hello world") from utf-8.jp's encoder, 1,405 characters
    /// let program = concat!(
    ///     r#"ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻   //*´∇｀*/ ['_']; o=(ﾟｰﾟ)  =_=3; c=(ﾟΘﾟ) =(ﾟｰﾟ)-(ﾟｰﾟ); "#,
    ///     // ... the rest of the 1,405 characters ...
    /// #   r#"(ﾟДﾟ) =(ﾟΘﾟ)= (o^_^o)/ (o^_^o);(ﾟДﾟ)={ﾟΘﾟ: '_' ,ﾟωﾟﾉ : ((ﾟωﾟﾉ==3) +'_') [ﾟΘﾟ] ,ﾟｰﾟﾉ :(ﾟωﾟﾉ+ "#,
    /// #   r#"'_')[o^_^o -(ﾟΘﾟ)] ,ﾟДﾟﾉ:((ﾟｰﾟ==3) +'_')[ﾟｰﾟ] }; (ﾟДﾟ) [ﾟΘﾟ] =((ﾟωﾟﾉ==3) +'_') [c^_^o];"#,
    /// #   r#"(ﾟДﾟ) ['c'] = ((ﾟДﾟ)+'_') [ (ﾟｰﾟ)+(ﾟｰﾟ)-(ﾟΘﾟ) ];(ﾟДﾟ) ['o'] = ((ﾟДﾟ)+'_') [ﾟΘﾟ];"#,
    /// #   r#"(ﾟoﾟ)=(ﾟДﾟ) ['c']+(ﾟДﾟ) ['o']+(ﾟωﾟﾉ +'_')[ﾟΘﾟ]+ ((ﾟωﾟﾉ==3) +'_') [ﾟｰﾟ] + "#,
    /// #   r#"((ﾟДﾟ) +'_') [(ﾟｰﾟ)+(ﾟｰﾟ)]+ ((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]+((ﾟｰﾟ==3) +'_') [(ﾟｰﾟ) - (ﾟΘﾟ)]+(ﾟДﾟ) ['c']+((ﾟДﾟ)+'_') [(ﾟｰﾟ)+(ﾟｰﾟ)]+ "#,
    /// #   r#"(ﾟДﾟ) ['o']+((ﾟｰﾟ==3) +'_') [ﾟΘﾟ];(ﾟДﾟ) ['_'] =(o^_^o) [ﾟoﾟ] [ﾟoﾟ];(ﾟεﾟ)=((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]+ "#,
    /// #   r#"(ﾟДﾟ) .ﾟДﾟﾉ+((ﾟДﾟ)+'_') [(ﾟｰﾟ) + (ﾟｰﾟ)]+((ﾟｰﾟ==3) +'_') [o^_^o -ﾟΘﾟ]+((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]+ "#,
    /// #   r#"(ﾟωﾟﾉ +'_') [ﾟΘﾟ]; (ﾟｰﾟ)+=(ﾟΘﾟ); (ﾟДﾟ)[ﾟεﾟ]='\\'; (ﾟДﾟ).ﾟΘﾟﾉ=(ﾟДﾟ+ ﾟｰﾟ)[o^_^o -(ﾟΘﾟ)];"#,
    /// #   r#"(oﾟｰﾟo)=(ﾟωﾟﾉ +'_')[c^_^o];(ﾟДﾟ) [ﾟoﾟ]='\"';(ﾟДﾟ) ['_'] ( (ﾟДﾟ) ['_'] (ﾟεﾟ+(ﾟДﾟ)[ﾟoﾟ]+ "#,
    /// #   r#"(ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((ﾟｰﾟ) + (ﾟΘﾟ))+ (c^_^o)+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ (ﾟｰﾟ)+ ((ﾟｰﾟ) + "#,
    /// #   r#"(ﾟΘﾟ))+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((ﾟｰﾟ) + (ﾟΘﾟ))+ (ﾟｰﾟ)+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((ﾟｰﾟ) + "#,
    /// #   r#"(ﾟΘﾟ))+ (ﾟｰﾟ)+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((ﾟｰﾟ) + (ﾟΘﾟ))+ ((ﾟｰﾟ) + (o^_^o))+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟｰﾟ)+ "#,
    /// #   r#"(c^_^o)+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((o^_^o) +(o^_^o))+ ((ﾟｰﾟ) + (o^_^o))+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ "#,
    /// #   r#"((ﾟｰﾟ) + (ﾟΘﾟ))+ ((ﾟｰﾟ) + (o^_^o))+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((o^_^o) +(o^_^o))+ "#,
    /// #   r#"((o^_^o) - (ﾟΘﾟ))+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ ((ﾟｰﾟ) + (ﾟΘﾟ))+ (ﾟｰﾟ)+ (ﾟДﾟ)[ﾟεﾟ]+(ﾟΘﾟ)+ "#,
    /// #   r#"(ﾟｰﾟ)+ (ﾟｰﾟ)+ "#,
    ///     r#"(ﾟДﾟ)[ﾟoﾟ]) (ﾟΘﾟ)) ('_');"#,
    /// );
    /// let decoded = ciphey::decoders::aaencode(program);
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    aaencode: AAEncodeDecoder, aliases ["aadecode"], key None;

    /// Cracks the ADFGX and ADFGVX ciphers: each character is written as a pair of the
    /// letters `ADFGX` (5×5 square) or `ADFGVX` (6×6 square), then the pairs are transposed
    /// with a columnar key. The key is reported as `square=<square>; key=<keyword>`.
    ///
    /// ```
    /// // pycipher's ADFGX example: its default square, key GERMAN
    /// let decoded = ciphey::decoders::adfgx(
    ///     "FFDGDFADDFAGAGGDAGAFDXDXDFDGDAXDDAGGDGDFAGDADDGDDADXDXGX",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "DEFENDTHEEASTWALLOFTHECASTLE");
    /// assert_eq!(
    ///     plaintext.key.as_deref(),
    ///     Some("square=PHQGMEAYLNOFDXKRCVSZWBUTI; key=CBFDAE")
    /// );
    /// ```
    adfgx: AdfgxDecoder, aliases ["adfgvx"], key None;

    /// Cracks the Affine cipher, E(x) = (a·x + b) mod 26. Ciphey ranks the keys by how
    /// English their letter pairs look and checks the best few. To decrypt with a known
    /// key, use [`affine_with_key`](super::affine_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::affine("Afccx, Bxscy!");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "Hello, World!");
    /// assert_eq!(plaintext.key.as_deref(), Some("a=7, b=3"));
    /// ```
    affine: AffineDecoder, aliases [], key Some(keys::AFFINE);

    /// Decodes Ascii85, the Base85 of Adobe and btoa, with or without its `<~ ~>`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::ascii85("<~BOu!rD]j7BEbo7~>");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    ascii85: Ascii85Decoder, aliases ["btoa"], key None;

    /// Cracks the ASCII shift cipher, every byte shifted by the same key: mod 256 like
    /// CyberChef's ADD, or mod 128 like dCode. The text's characters are read as bytes
    /// (Latin-1), and Base64 is read too when its bytes aren't UTF-8. The key is reported as
    /// `7 (mod 256)`.
    ///
    /// ```
    /// // "hello world" with 7 added to every byte
    /// let decoded = ciphey::decoders::ascii_shift("olssv'~vysk");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("7 (mod 256)"));
    /// ```
    ascii_shift: AsciiShiftDecoder, aliases ["byte_shift"], key None;

    /// Decodes Atbash, which swaps A and Z, B and Y, and so on.
    ///
    /// ```
    /// let decoded = ciphey::decoders::atbash("svool dliow");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    atbash: AtbashDecoder, aliases [], key None;

    /// Decodes backslash escapes as C, Python and JavaScript string literals write them:
    /// `\110`, `\x48`, `\n` and so on. Escapes stand for bytes, read as UTF-8.
    ///
    /// ```
    /// let decoded = ciphey::decoders::backslash_escapes(r"\x68\x65\x6c\x6c\x6f\x20\x77\x6f\x72\x6c\x64");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    backslash_escapes: BackslashEscapeDecoder, aliases ["backslash_escape", "string_escapes"], key None;

    /// Decodes Bacon's cipher: five A/B symbols per letter, which can be any two
    /// characters or hidden in the letter case of a cover text. The key says which
    /// alphabet and which symbols it took.
    ///
    /// ```
    /// let decoded = ciphey::decoders::baconian("AABBB AABAA ABABA ABABA ABBAB");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO");
    /// assert_eq!(plaintext.key.as_deref(), Some("standard, A=A B=B"));
    /// ```
    baconian: BaconianDecoder, aliases ["bacon"], key None;

    /// Decodes Base100, which writes every byte as one emoji.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base100("👟👜👣👣👦🐗👮👦👩👣👛");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base100: Base100Decoder, aliases ["emoji"], key None;

    /// Decodes Base2048, which writes 11 bits as one Unicode character. The key says whose
    /// characters it uses: `qntm` (the original, npm) or `rust-base2048` (also PyPI).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base2048("ڵϠɲණæஊಢࢷ");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("qntm"));
    /// ```
    base2048: Base2048Decoder, aliases [], key None;

    /// Decodes Base32.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base32("NBSWY3DPEB3W64TMMQ======");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base32: Base32Decoder, aliases ["b32"], key None;

    /// Decodes Base32768, which writes 15 bits as one Unicode character.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base32768("媒腻㐤┖ꈳ埳");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    base32768: Base32768Decoder, aliases [], key None;

    /// Decodes Base32 written with base32hex, Crockford's, the z-base-32 or the Nano
    /// alphabet, trying each one. The key names the alphabet. Standard Base32 is
    /// [`base32`](fn@base32).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base32_variants(
    ///     "AHM6A83HENMP6TS0C9S6YXVE41K6YY10D9TPTW3K41QQCSBJ41T6GS90DHGQMY90CHQPE",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "The quick brown fox jumps over the lazy dog");
    /// assert_eq!(plaintext.key.as_deref(), Some("Crockford"));
    /// ```
    base32_variants: Base32VariantsDecoder, aliases [], key None;

    /// Decodes Base36, text written as one number in base 36 (digits `0` to `9`, then `a` to
    /// `z`, in either case).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base36("fuvrsivvnfrbjwajo");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base36: Base36Decoder, aliases [], key None;

    /// Decodes Base45 (RFC 9285), the encoding of binary data in QR codes. An `HC1:` prefix
    /// (EU Digital COVID Certificates) is skipped.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base45("+8D VD82EK4F.KEA2");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    base45: Base45Decoder, aliases ["rfc9285"], key None;

    /// Decodes Base58 with the Bitcoin alphabet, the usual one.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base58_bitcoin("StV1DL6CwTryKyV");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base58_bitcoin: Base58BitcoinDecoder, aliases ["base58"], key None;

    /// Decodes Base58 with Flickr's alphabet.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base58_flickr("rTu1dk6cWsRYjYu");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base58_flickr: Base58FlickrDecoder, aliases [], key None;

    /// Decodes Monero's Base58: blocks of 8 bytes, each written in 11 digits.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base58_monero("JTmsyNwG6XQ1fS9Z");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base58_monero: Base58MoneroDecoder, aliases [], key None;

    /// Decodes Base58 with Ripple's alphabet.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base58_ripple("StVrDLaUATiyKyV");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base58_ripple: Base58RippleDecoder, aliases [], key None;

    /// Decodes Base62, text written as one number in base 62. Both orders of the letters are
    /// tried, and the key names the one that worked: `0-9A-Za-z` or `0-9a-zA-Z`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base62("AAwf93rvy4aWQVw");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("0-9A-Za-z"));
    /// ```
    base62: Base62Decoder, aliases ["b62"], key None;

    /// Decodes Base64, standard or URL-safe.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base64("aGVsbG8gd29ybGQ=");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base64: Base64Decoder, aliases ["b64"], key None;

    /// Decodes Base64 written with a non-standard alphabet, such as crypt(3)'s itoa64,
    /// bcrypt's or CyberChef's Atom128, trying each one. The key names the alphabet.
    /// Standard and URL-safe Base64 are [`base64`](fn@base64).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base64_alt(
    ///     "J4VZ653pOKBf647mPrRi64NjS0/eRKpkQm/jRaJm65FcNG/gMLdt64FjNk==",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "The quick brown fox jumps over the lazy dog");
    /// assert_eq!(plaintext.key.as_deref(), Some("itoa64 / crypt(3)"));
    /// ```
    base64_alt: Base64AltDecoder, aliases [], key None;

    /// Decodes Base65536, which writes two bytes as one Unicode character.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base65536("𒅓鹨𖡮𒀠啦ꍢ顡啫𓍱𓁡𠁴唬𓍪鱤啥𖥭𔐠𔕯ᔮ");
    /// assert_eq!(decoded.candidates[0].text, "Sphinx of black quartz, judge my vow.");
    /// ```
    base65536: Base65536Decoder, aliases [], key None;

    /// Decodes Base69, which writes 7 bytes as 16 characters.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base69("0AZAtABBeB8A-AyB3AXBIBBBgAAAAA3=");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base69: Base69Decoder, aliases [], key None;

    /// Decodes Base85 with the RFC 1924 alphabet. Adobe's is [`ascii85`](fn@ascii85) and
    /// ZeroMQ's [`z85`](fn@z85).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base85("Xk~0{Zy<MXa%^M");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base85: Base85Decoder, aliases ["rfc1924"], key None;

    /// Decodes basE91.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base91("TPwJh>Io2Tv!lE");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base91: Base91Decoder, aliases [], key None;

    /// Decodes Base92.
    ///
    /// ```
    /// let decoded = ciphey::decoders::base92("Fc_$aOTdKnsM*k");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    base92: Base92Decoder, aliases [], key None;

    /// Decodes character codes written in base 3 (ternary) or another base from 4 to 36,
    /// trying each one that fits. The key names the base. Bases 2, 8, 10 and 16 are
    /// [`binary`](fn@binary), [`octal`](fn@octal), [`decimal`](fn@decimal) and
    /// [`hexadecimal`](fn@hexadecimal).
    ///
    /// ```
    /// let decoded = ciphey::decoders::base_n("404 401 413 413 421 112 434 421 424 413 400");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("base 5"));
    /// ```
    base_n: BaseNDecoder, aliases ["base_n_charcode", "ternary"], key None;

    /// Decodes Baudot code (ITA2 and the US teletypewriter variant), five bits per
    /// character with letter and figure shifts. The key says how it read the bits.
    ///
    /// ```
    /// let decoded = ciphey::decoders::baudot(
    ///     "10100 00001 10010 10010 11000 00100 10011 11000 01010 10010 01001",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO WORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("MSB-first, US-TTY"));
    /// ```
    baudot: BaudotDecoder, aliases ["ita2", "murray"], key None;

    /// Cracks the Beaufort cipher, the reciprocal Vigenère variant P = K − C: Ciphey finds
    /// the key length and the key from the letter statistics. It needs about 15 letters
    /// per key letter to be reliable. To decrypt with a known key, use
    /// [`beaufort_with_key`](super::beaufort_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::beaufort(
    ///     "Zaiv bh et vgh qbl cdyfvgxkuk nglix bdbzghel mbk knebh sxi cnw, lfk dhg mbk l lyxle.",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
    /// );
    /// assert_eq!(plaintext.key.as_deref(), Some("LEMON"));
    /// ```
    beaufort: BeaufortDecoder, aliases [], key Some(keys::BEAUFORT);

    /// Decodes Bech32 and Bech32m, such as Bitcoin's SegWit addresses (`bc1…`) and Nostr's
    /// keys (`npub1…`). The checksum has to be right. Output that isn't text is hex; for a
    /// SegWit address it is the witness program, without the version.
    ///
    /// ```
    /// let decoded = ciphey::decoders::bech32("ciphey1dpjkcmr0ypmk7unvvs4w4jxq");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    ///
    /// let decoded = ciphey::decoders::bech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    /// assert_eq!(decoded.candidates[0].text, "751e76e8199196d454941c45d1b3a323f1433bd6");
    /// ```
    bech32: Bech32Decoder, aliases ["bech32m"], key None;

    /// Cracks the Bifid cipher, which mixes up the rows and columns that letters have in a
    /// keyed 5×5 square. It tries the squares of well-known examples from 10 letters, keywords
    /// from about 20, and any square from 120, which can take a second or two. The plaintext has
    /// I for J. The key is the keyword, or the square row by row, and the period, unless the
    /// whole message is one block. To decrypt with a known key, use
    /// [`bifid_with_key`](super::bifid_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::bifid("YYMZZDCHXZDTATKLQRGZCISUDREN");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "DEFENDTHEEASTWALLOFTHECASTLE");
    /// assert_eq!(plaintext.key.as_deref(), Some("CIPHEY, period=5"));
    /// ```
    bifid: BifidDecoder, aliases [], key Some(keys::BIFID);

    /// Decodes a big integer: the bytes of the text read as one big-endian number and
    /// written in decimal, as PyCryptodome's `long_to_bytes` decodes it. An optional
    /// `name =` prefix (`m = 4149…`) and Python 2's trailing `L` are accepted.
    ///
    /// ```
    /// let decoded = ciphey::decoders::big_integer("126207244316550804821666916");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    big_integer: BigIntegerDecoder, aliases ["long_to_bytes", "bigint"], key None;

    /// Decodes character codes written in binary, trying every code length from 1 to 24
    /// bits. Of groups of four bits it also gives the hexadecimal digits they stand for.
    ///
    /// ```
    /// let decoded = ciphey::decoders::binary(
    ///     "01101000 01100101 01101100 01101100 01101111 00100000 01110111 01101111 01110010 01101100 01100100",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    ///
    /// let decoded = ciphey::decoders::binary("1011 1001 1010 1100");
    /// assert_eq!(decoded.candidates[0].text, "B9AC");
    /// ```
    binary: BinaryDecoder, aliases ["bin"], key None;

    /// Cracks bytes that all had their bits rotated, inverted (NOT) or reversed, given as
    /// hex, Base64 or raw bytes. The key is what was done to the plaintext: `ROL 1` to
    /// `ROL 7` (`ROL 5` is also `ROR 3`), `NOT` or `bit reverse`. Swapped nibbles are
    /// `ROL 4 (nibble swap)`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::bitwise_rotate("432b63637b01bb7b936323");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("ROL 3"));
    /// ```
    bitwise_rotate: BitwiseRotateDecoder,
        aliases ["rol", "ror", "bitwise_not", "nibble_swap", "bit_reverse"],
        key None;

    /// Decodes Braille.
    ///
    /// ```
    /// let decoded = ciphey::decoders::braille("⠓⠑⠇⠇⠕⠀⠺⠕⠗⠇⠙");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    braille: BrailleDecoder, aliases [], key None;

    /// Runs a Brainfuck program and returns what it prints. Programs that run too long are
    /// stopped.
    ///
    /// ```
    /// let decoded = ciphey::decoders::brainfuck(
    ///     ">++++++++[<+++++++++>-]<.>++++[<+++++++>-]<+.+++++++..+++.>>++++++[<+++++++>-]<++.------------.>++++++[<+++++++++>-]<+.<.+++.------.--------.>>>++++[<++++++++>-]<+.",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "Hello, World!");
    /// ```
    brainfuck: BrainfuckInterpreter, aliases ["bf"], key None;

    /// Runs a program in Alphuck, Pikalang, ReverseFuck, Blub!, Binaryfuck or Spoon, which
    /// are Brainfuck with other symbols, and returns what it prints. The key is the dialect.
    /// Programs that run too long are stopped.
    ///
    /// ```
    /// // `++++++++[>+++++++++++++<-]>.+.` in Alphuck
    /// let decoded = ciphey::decoders::brainfuck_dialects("eeeeeeeepaeeeeeeeeeeeeecisajej");
    /// assert_eq!(decoded.candidates[0].text, "hi");
    /// assert_eq!(decoded.candidates[0].key.as_deref(), Some("Alphuck"));
    /// ```
    brainfuck_dialects: BrainfuckDialectsDecoder,
        aliases ["alphuck", "pikalang", "reversefuck", "blub", "binaryfuck", "spoon"], key None;

    /// Decodes Bubble Babble, bytes written as words that can be pronounced, as in the SSH
    /// key fingerprints of `ssh-keygen -B`. The checksum has to be right.
    ///
    /// ```
    /// let decoded = ciphey::decoders::bubble_babble("xipak-herek-serid-batak-zusuk-sunex");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    bubble_babble: BubbleBabbleDecoder, aliases [], key None;

    /// Undoes the Burrows-Wheeler transform (BWT) of a text with an end marker (`$`, `|`, `#`,
    /// NUL or ETX) or with its row number after it (`nnbaaa, 3`). Without either, it finds the
    /// start of English text by its words. The key is `marker='$'` or `index=3`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::burrows_wheeler("odlh$rellwo ");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("marker='$'"));
    /// ```
    burrows_wheeler: BurrowsWheelerDecoder, aliases ["bwt"], key None;

    /// Decompresses bzip2 written as Base64 (`QlpoOTFBWSZTW…`), as hex (`425a68…`) or as
    /// raw bytes, including files with several streams.
    ///
    /// ```
    /// let decoded = ciphey::decoders::bzip2(
    ///     "QlpoOTFBWSZTWUWd7mEAAAQTgEAABAA////wIAAxRoaAAAAx6ammTIYRtG1HYmIISe16oVNlZbEl4+JgsfiYOd1MCW+c6F3JFOFCQRZ3uYQ=",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "The quick brown fox jumps over the lazy dog");
    /// ```
    bzip2: Bzip2Decoder, aliases ["bz2"], key None;

    /// Cracks the Caesar cipher, ROT13 included: the shift that Ciphey's checks accept
    /// comes back as the plaintext, with the shift as its key. To decrypt with a known
    /// shift, use [`caesar_with_key`](super::caesar_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::caesar("uryyb guvf vf ybat grkg");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello this is long text");
    /// assert_eq!(plaintext.key.as_deref(), Some("13"));
    /// ```
    caesar: CaesarDecoder, aliases ["rot13"], key Some(keys::CAESAR);

    /// Decodes Chuck Norris unary, the CodinGame puzzle's way of writing 7-bit ASCII with only
    /// zeros and spaces.
    ///
    /// ```
    /// let decoded = ciphey::decoders::chuck_norris(
    ///     "0 00 00 0 0 0 00 000 0 00 00 00 0 0 00 0 0 000 00 0 0 00 00 00 0 00 00 0 0 00 00 00 0 00 00 0 0 0000 00 0 0 0 00 00000 0 000 00 0 0 00000 00 0 0 0000000 00 00 0 0 00 0 0 00 00 0 0 00 00 00 0 00 00 00 0 0 00 00",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    chuck_norris: ChuckNorrisDecoder, aliases ["unary"], key None;

    /// Decodes Cisco IOS type 7 passwords, the `password 7 …` of a router config: an
    /// offset of 00 to 15, then the password XORed with a fixed key, in hex. A `password 7`
    /// or `key 7` in front is skipped. Most passwords aren't words, so Ciphey's checks only
    /// recognise some of them, like a common password.
    ///
    /// ```
    /// let decoded = ciphey::decoders::cisco_type7("password 7 02050D480809");
    /// assert_eq!(decoded.plaintext().unwrap().text, "cisco");
    ///
    /// let decoded = ciphey::decoders::cisco_type7("073C345C1D1B2A5614000E1845");
    /// assert_eq!(decoded.candidates[0].text, "Sup3rS3cret!");
    /// ```
    cisco_type7: CiscoType7Decoder, aliases ["cisco7", "type7"], key None;

    /// Decodes Citrix CTX1, which Citrix uses to obfuscate stored passwords.
    ///
    /// ```
    /// let decoded = ciphey::decoders::citrix_ctx1("MNGIKIANMEGBKIANMHGCOHECJADFPPFKINCIOBEEIFCA");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    citrix_ctx1: CitrixCTX1Decoder, aliases ["ctx1"], key None;

    /// Cracks the columnar transposition, which writes the text in rows under a keyword and
    /// reads the columns in the alphabetical order of its letters. Ciphey finds the order
    /// without the keyword, for up to 12 columns, with English letter statistics.
    ///
    /// ```
    /// let decoded = ciphey::decoders::columnar_transposition("EVLNACDTESEAROFODEECWIREE");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "WEAREDISCOVEREDFLEEATONCE");
    /// // The numbers under the letters of ZEBRAS
    /// assert_eq!(plaintext.key.as_deref(), Some("columns=6, order=6-3-2-4-1-5"));
    /// ```
    columnar_transposition: ColumnarTranspositionDecoder, aliases ["columnar"], key None;

    /// Decodes the Core Socialist Values encoding (社会主义核心价值观编码): the UTF-8
    /// bytes of the text as base-12 digits, each written as one of the twelve
    /// two-character values from 富强 (0) to 友善 (11).
    ///
    /// ```
    /// let decoded = ciphey::decoders::core_socialist_values(
    ///     "公正爱国公正平等公正友善公正公正友善公正公正诚信平等文明富强法治法治公正诚信平等法治文明公正诚信文明公正自由",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    core_socialist_values: CoreSocialistValuesDecoder, aliases ["core_values", "社会主义核心价值观"], key None;

    /// Decodes character codes written in decimal, also as `String.fromCharCode(...)`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::decimal("104 101 108 108 111 32 119 111 114 108 100");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    decimal: DecimalDecoder, aliases ["charcode"], key None;

    /// Decodes DNA or RNA codons, triplets of `ACGT` or `ACGU`, to one-letter amino-acid
    /// codes with the standard genetic code. Stop codons become spaces.
    ///
    /// ```
    /// let decoded = ciphey::decoders::dna_codon("ATG GAA GAA ACA TAA ATG GAA TAA GCA ACA TAA GAC GCA TGG AAC");
    /// assert_eq!(decoded.plaintext().unwrap().text, "MEET ME AT DAWN");
    /// ```
    dna_codon: DnaCodonDecoder, aliases ["dna", "codon", "codons"], key None;

    /// Decodes bytes written as DNA or RNA nucleotides, two bits each. Every assignment of
    /// the bases to 00, 01, 10 and 11 is tried, and the key says which one it was.
    ///
    /// ```
    /// let decoded = ciphey::decoders::dna_nucleotide("CGGACGCCCGTACGTACGTTAGAACTCTCGTTCTAGCGTACGCA");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("A=00 C=01 G=10 T=11"));
    /// ```
    dna_nucleotide: DnaNucleotideDecoder, aliases ["nucleotide", "nucleotides"], key None;

    /// Cracks the double transposition: two columnar transpositions one after the other, with
    /// different keywords. Ciphey finds both column orders without the keywords, for keys of
    /// 2 to 7 columns each, with English letter statistics.
    ///
    /// ```
    /// let decoded = ciphey::decoders::double_transposition(
    ///     "TFANWSLEIESEHTIFTDESTOWATWFARAIHTDESETNTGIAAIIEGTATNTOGWCHOHIESOETSTEOHLEHSFAEIELSSSEIOMWHUATOOYOHABSKFOWOTWHOTHANCISTSPHBTSOWFEAREWMCIFREESSSAFESEIISTOSESIDPTNWTLHEIFSOIMOTF",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS"
    /// );
    /// // The numbers under the letters of ZEBRAS, then of STRIPE
    /// assert_eq!(
    ///     plaintext.key.as_deref(),
    ///     Some("columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1")
    /// );
    /// ```
    double_transposition: DoubleTranspositionDecoder, aliases ["double"], key None;

    /// Decodes DTMF (touch-tone) frequency pairs, one low and one high frequency per
    /// telephone key in either order, so `852-1336` is `8`. The output is the keys 0 to 9,
    /// `*`, `#` and A to D.
    ///
    /// ```
    /// let decoded = ciphey::decoders::dtmf("852-1336 770-1477 852-1209 770-1336 697-1477 941-1336 852-1477");
    /// assert_eq!(decoded.candidates[0].text, "8675309");
    /// ```
    dtmf: DtmfDecoder, aliases ["touch_tone"], key None;

    /// Decodes EBCDIC, the character encoding of IBM mainframes, given as hex, as Base64 or
    /// with one character per byte. The key is the code page: `cp037`, `cp1047` or `cp500`.
    /// Text that is the same in all of them has the key `cp037`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::ebcdic("888593939640a6969993845a");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world!");
    /// ```
    ebcdic: EbcdicDecoder, aliases ["cp037", "cp1047", "cp500"], key None;

    /// Cracks the four-square cipher, which encrypts pairs of letters with two keyed 5×5
    /// squares. It tries well-known keywords from 18 letters, dictionary words from 40, and
    /// any squares from 200, which can take a second or two. The plaintext comes back upper
    /// case and without spaces. The key is the two keywords, or the two squares row by row,
    /// the top right one first. To decrypt with known keywords, use
    /// [`four_square_with_key`](super::four_square_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::four_square("FYGMKYHOBXMFKKKIMD");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELPMEOBIWANKENOBI");
    /// assert_eq!(plaintext.key.as_deref(), Some("EXAMPLE KEYWORD"));
    /// ```
    four_square: FourSquareDecoder, aliases [], key Some(keys::FOUR_SQUARE);

    /// Cracks Fractionated Morse, Morse code with a letter for every three dots, dashes and
    /// separators. It tries keywords from 10 letters, and any alphabet from 60, which can take a
    /// few tenths of a second. The key is the keyword, or the 26 letters of the triplets from
    /// `...` to `xx-`. To decrypt with a known key, use
    /// [`fractionated_morse_with_key`](super::fractionated_morse_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::fractionated_morse("ESOAVVLJRSSTRX");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "DEFEND THE EAST");
    /// assert_eq!(plaintext.key.as_deref(), Some("ROUNDTABLE"));
    /// ```
    fractionated_morse: FractionatedMorseDecoder, aliases [], key Some(keys::FRACTIONATED_MORSE);

    /// Decompresses gzip written as Base64 or hex. The key is the file name stored in the
    /// archive, if it has one.
    ///
    /// ```
    /// let decoded = ciphey::decoders::gzip(
    ///     "H4sIAAAAAAAC/wvJSFUoLM1MzlZIKsovz1NIy69QyCrNLShWyC9LLVIoAUrnJFZVKqTkpwMAOaNPQSsAAAA=",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "The quick brown fox jumps over the lazy dog");
    /// ```
    gzip: GzipDecoder, aliases [], key None;

    /// Cracks an unsalted MD5, NTLM, MD4, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 hash
    /// with a wordlist. A built-in list of common passwords is tried first, then the wordlist
    /// set with [`Config::wordlist`] (the CLI's `--wordlist`) if there is one. The cracked
    /// word is the plaintext and the algorithm, e.g. `"MD5"`, is the key.
    ///
    /// Cracked or not, [`Decoded::hash_candidates`] lists every hash type the text can be,
    /// as [`identify_hash`](crate::decoders::identify_hash) does.
    ///
    /// ```
    /// // MD5 of "password"
    /// let decoded = ciphey::decoders::hash("5f4dcc3b5aa765d61d8327deb882cf99");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "password");
    /// assert_eq!(plaintext.key.as_deref(), Some("MD5"));
    ///
    /// // An NTLM hash has 32 hex digits too, so it is the match that tells them apart
    /// let decoded = ciphey::decoders::hash("8846f7eaee8fb117ad06bdd830b7586c");
    /// assert_eq!(decoded.plaintext().unwrap().key.as_deref(), Some("NTLM"));
    ///
    /// // The NTLM hash of a word in neither list isn't cracked, but NTLM is among the types
    /// let decoded = ciphey::decoders::hash("b4b9b02e6f09a9bd760f388b67351e2b");
    /// assert!(decoded.is_empty());
    /// assert!(decoded.hash_candidates.iter().any(|hash| hash.name == "NTLM"));
    /// ```
    ///
    /// [`Config::wordlist`]: crate::config::Config::wordlist
    hash: HashDecoder, aliases ["hash_cracker", "dictionary"], key None;

    /// Decodes hexadecimal.
    ///
    /// ```
    /// let decoded = ciphey::decoders::hexadecimal("68656c6c6f20776f726c64");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    hexadecimal: HexadecimalDecoder, aliases ["hex", "base16"], key None;

    /// Decodes a hex dump back to the bytes that were dumped: the output of `xxd`,
    /// `hexdump -C`, `od` and similar. The offsets and the ASCII column are ignored.
    ///
    /// ```
    /// let decoded = ciphey::decoders::hexdump(
    ///     "00000000: 4865 6c6c 6f2c 2057 6f72 6c64 21         Hello, World!",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "Hello, World!");
    /// ```
    hexdump: HexdumpDecoder, aliases ["xxd", "od"], key None;

    /// Cracks the Hill cipher with a 2×2 or 3×3 key: blocks of letters multiplied, as
    /// column vectors, by an invertible matrix mod 26. Ciphey recovers the matrix row by
    /// row from letter statistics, so it needs about 30 letters for a 2×2 key and 120 for
    /// a 3×3 one. The key is the encryption matrix, rows in order. To decrypt with a known
    /// key, use [`hill_with_key`](super::hill_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::hill(
    ///     "WSRZWSFRAVCAQLFKNVAVYYOEPZRGJQHFLONVFMWPCJLDXDHIKYYVHIQOUWWPFRPJBN",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "MEETMEATTHEOLDLIGHTHOUSEAFTERMIDNIGHTANDBRINGTHEMAPTHEKEYANDATORCH",
    /// );
    /// assert_eq!(plaintext.key.as_deref(), Some("[[3,3],[2,5]]"));
    /// ```
    hill: HillDecoder, aliases [], key Some(keys::HILL);

    /// Decodes HTML entities such as `&lt;`, `&#233;` and `&#x2615;`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::html_entities("&lt;b&gt;Tom &amp; Jerry&lt;/b&gt;");
    /// assert_eq!(decoded.candidates[0].text, "<b>Tom & Jerry</b>");
    /// ```
    html_entities: HtmlEntityDecoder, aliases ["html", "html_entity"], key None;

    /// Decodes JJEncode, JavaScript written with only symbols and the name of one variable,
    /// back to its source. A program starts `$=~[];$={___:++$,`. Nothing is run.
    ///
    /// ```
    /// // jjencode("$", "hello world")
    /// let program = concat!(
    ///     r#"$=~[];$={___:++$,$$$$:(![]+"")[$],__$:++$,$_$_:(![]+"")[$],_$_:++$,$_$$:({}+"")[$],"#,
    ///     r#"$$_$:($[$]+"")[$],_$$:++$,$$$_:(!""+"")[$],$__:++$,$_$:++$,$$__:({}+"")[$],"#,
    ///     r#"$$_:++$,$$$:++$,$___:++$,$__$:++$};$.$_=($.$_=$+"")[$.$_$]+($._$=$.$_[$.__$])+"#,
    ///     r#"($.$$=($.$+"")[$.__$])+((!$)+"")[$._$$]+($.__=$.$_[$.$$_])+($.$=(!""+"")[$.__$])+"#,
    ///     r#"($._=(!""+"")[$._$_])+$.$_[$.$_$]+$.__+$._$+$.$;$.$$=$.$+(!""+"")[$._$$]+$.__+$._+"#,
    ///     r#"$.$+$.$$;$.$=($.___)[$.$_][$.$_];$.$($.$($.$$+"\""+"\\"+$.__$+$.$_$+$.___+$.$$$_+"#,
    ///     r#"(![]+"")[$._$_]+(![]+"")[$._$_]+$._$+"\\"+$.$__+$.___+"\\"+$.__$+$.$$_+$.$$$+$._$+"#,
    ///     r#""\\"+$.__$+$.$$_+$._$_+(![]+"")[$._$_]+$.$$_$+"\"")())();"#,
    /// );
    /// let decoded = ciphey::decoders::jjencode(program);
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    jjencode: JJEncodeDecoder, aliases ["jjdecode"], key None;

    /// Evaluates JSFuck, JavaScript written with only `[]()!+`, with a small built-in
    /// evaluator: no JavaScript is run. A program wrapped in `Function(...)()` comes back
    /// as its source.
    ///
    /// ```
    /// let decoded = ciphey::decoders::jsfuck("(![]+[])[+[]]+([][[]]+[])[+[]]+([][[]]+[])[+!+[]]");
    /// assert_eq!(decoded.candidates[0].text, "fun");
    /// ```
    jsfuck: JsFuckDecoder, aliases [], key None;

    /// Finds a JSON object behind binary data, such as a signature or a length, in Base64 or
    /// hex. The object has to be complete and to end where the data ends. The binary data is
    /// left out.
    ///
    /// ```
    /// // Four bytes that aren't text, then the JSON
    /// let decoded = ciphey::decoders::json_after_binary("VbAa93sidXNlciI6ImFsaWNlIn0=");
    /// assert_eq!(decoded.plaintext().unwrap().text, r#"{"user":"alice"}"#);
    /// ```
    json_after_binary: JsonAfterBinaryDecoder, aliases ["binary_json"], key None;

    /// Decodes the payload of a JSON Web Token. The signature isn't checked. The key is the
    /// decoded header.
    ///
    /// ```
    /// let decoded = ciphey::decoders::jwt(
    ///     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    /// );
    /// let payload = decoded.plaintext().unwrap();
    /// assert_eq!(payload.text, r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#);
    /// assert_eq!(payload.key.as_deref(), Some(r#"{"alg":"HS256","typ":"JWT"}"#));
    /// ```
    jwt: JwtDecoder, aliases ["json_web_token"], key None;

    /// Decodes Kenny code (KennySpeak), which writes each letter as three of the sounds `m`,
    /// `p` and `f` that South Park's Kenny makes.
    ///
    /// ```
    /// let decoded = ciphey::decoders::kenny_code("Mfpmpppmfpmfppf");
    /// assert_eq!(decoded.plaintext().unwrap().text, "Hello");
    /// ```
    kenny_code: KennyCodeDecoder, aliases ["kenny", "kennyspeak", "southpark"], key None;

    /// Decodes text typed on one keyboard layout and read as another: QWERTY, Dvorak,
    /// Colemak and AZERTY, each way, and the keyboard cipher that writes the alphabet in
    /// QWERTY key order (A is Q, B is W, ...). The key names the layouts, as
    /// `typed→read`.
    ///
    /// ```
    /// // `hello world` typed on QWERTY keys and read as Dvorak
    /// let decoded = ciphey::decoders::keyboard_layout("d.nnr ,rpne");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("QWERTY→Dvorak"));
    /// ```
    keyboard_layout: KeyboardLayoutDecoder, aliases ["keyboard_change"], key None;

    /// Cracks the keyboard shift cipher, where every key was replaced by a neighbouring
    /// key: one or two to the right or left, or the key above or below, on US QWERTY, or
    /// one along the letter rows of AZERTY or QWERTZ. The key names the shift that
    /// encrypted the text.
    ///
    /// ```
    /// let decoded = ciphey::decoders::keyboard_shift("jr;;p ept;f");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("QWERTY right 1"));
    /// ```
    keyboard_shift: KeyboardShiftDecoder, aliases [], key None;

    /// Decodes leetspeak, letters written as look-alike digits and symbols (`3` for e,
    /// `|<` for k). `1`, `|` and `2` each stand for two letters, and Ciphey picks the one
    /// that makes an English word. Text where fewer than half of the words with a digit or
    /// symbol in them read as words returns no candidates.
    ///
    /// ```
    /// let decoded = ciphey::decoders::leetspeak("l337 5p34k 15 3l173");
    /// assert_eq!(decoded.plaintext().unwrap().text, "leet speak is elite");
    /// ```
    leetspeak: LeetspeakDecoder, aliases ["leet", "1337"], key None;

    /// Decompresses LZ4 frames written as Base64 (`BCJNG…`), as hex (`04224d18…`) or as raw
    /// bytes, including data with several frames.
    ///
    /// ```
    /// let decoded = ciphey::decoders::lz4(
    ///     "BCJNGGhAJQAAAAAAAACOJQAAgFNwaGlueCBvZiBibGFjayBxdWFydHosIGp1ZGdlIG15IHZvdy4AAAAA",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "Sphinx of black quartz, judge my vow.");
    /// ```
    lz4: Lz4Decoder, aliases [], key None;

    /// Decompresses text from the JavaScript library lz-string, written with its
    /// `compressToBase64` or `compressToEncodedURIComponent`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::lz_string(
    ///     "MoBwFglgdgHgBAewGZwEYBsCGBjA1nARwFdMAnAFwC8AaOAKyIBMBzAUzgFsBPOANwQDuAOiA===",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "Sphinx of black quartz, judge my vow.");
    /// ```
    lz_string: LzStringDecoder, aliases [], key None;

    /// Runs a program in Malbolge, the language made to be as hard to program in as possible,
    /// and returns what it prints. Programs that read input or run too long are stopped.
    ///
    /// ```
    /// // From https://en.wikipedia.org/wiki/Malbolge
    /// let program = concat!(
    ///     r#"(=<`#9]~6ZY327Uv4-QsqpMn&+Ij"'E%e{Ab~w=_:]Kw"#,
    ///     r#"%o44Uqp0/Q?xNvL:`H%c#DD2^WV>gY;dts76qKJImZkj"#,
    /// );
    /// let decoded = ciphey::decoders::malbolge(program);
    /// assert_eq!(decoded.plaintext().unwrap().text, "Hello, world.");
    /// ```
    malbolge: MalbolgeDecoder, aliases [], key None;

    /// Decodes Manchester code (phase encoding), which writes each bit as `01` or `10`, in
    /// the IEEE 802.3 or the G. E. Thomas convention. The key names the convention and the
    /// character length. Bits that aren't text are returned as `0`s and `1`s.
    ///
    /// ```
    /// let decoded = ciphey::decoders::manchester(
    ///     "10010110011010101001011010011001100101100101101010010110010110101001011001010101101001101010101010010101100101011001011001010101100101011010011010010110010110101001011010011010",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "hello world");
    /// assert_eq!(plaintext.key.as_deref(), Some("IEEE 802.3, 8-bit"));
    /// ```
    manchester: ManchesterDecoder, aliases ["phase_encoding"], key None;

    /// Decodes Microsoft Script Encoder (`screnc.exe`), which hides JScript and VBScript in
    /// `.jse` and `.vbe` files and in web pages. Each block from `#@~^` to `^#~@` is replaced
    /// by its script, and other text stays.
    ///
    /// ```
    /// let decoded = ciphey::decoders::microsoft_script("#@~^FQAAAA==C^+.D`rt+^VK~hKDsNr#IRAcAAA==^#~@");
    /// assert_eq!(decoded.plaintext().unwrap().text, "alert(\"hello world\");");
    /// ```
    microsoft_script: MicrosoftScriptDecoder, aliases ["screnc", "jse", "vbe"], key None;

    /// Decodes MIME encoded-words (RFC 2047), the `=?charset?B?...?=` and
    /// `=?charset?Q?...?=` of email headers.
    ///
    /// ```
    /// let decoded = ciphey::decoders::mime_encoded_word("=?utf-8?b?Q2Fmw6kgb2zDqSDigJMgcsOpc3Vtw6k=?=");
    /// assert_eq!(decoded.candidates[0].text, "Café olé – résumé");
    /// ```
    mime_encoded_word: MimeEncodedWordDecoder, aliases ["rfc2047", "encoded_word"], key None;

    /// Decodes Modhex, the hexadecimal with the letters `cbdefghijklnrtuv` that YubiKeys
    /// type. Output that isn't text, such as a one-time password, is hex.
    ///
    /// ```
    /// let decoded = ciphey::decoders::modhex("hj hg hr hr hv dc ii hv id hr hf");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    ///
    /// let decoded = ciphey::decoders::modhex("cccjgjgkhcbbirdrfdnlnghhfgrtnnlgedjlftrbdeut");
    /// assert_eq!(decoded.candidates[0].text, "0008585960117c2c42bab56645cdbba5328a4dc123ed");
    /// ```
    modhex: ModhexDecoder, aliases ["yubikey"], key None;

    /// Cracks monoalphabetic substitution, where any permutation of the alphabet is the
    /// key (cryptograms, Aristocrats, Patristocrats). It needs at least 60 letters. The key
    /// gives the cipher letter of each plaintext letter A to Z. To decrypt with a known
    /// key, use [`monoalphabetic_substitution_with_key`](super::monoalphabetic_substitution_with_key).
    ///
    /// Ciphey remembers, for as long as the process runs, the letter patterns it couldn't
    /// solve, so asking again about the same text, or another substitution of it, returns
    /// no candidates.
    ///
    /// This is the cipher usually called simple substitution. Ciphey's decoder named
    /// `simplesubstitution` is another one, [`symbol_substitution`].
    ///
    /// ```
    /// let decoded = ciphey::decoders::monoalphabetic_substitution(
    ///     "Qaxeiw ar pf pvcdopcaq giqkwxcadf cddn. Wdv masi ac ifqkwxcig cizc pfg ac ckair cd \
    ///      tdkl dvc tepc tpr gdfi cd ac, ceif redtr wdv cei xnpafcizc. Ac lfdtr opfw ifqdgafmr \
    ///      pfg qnprraqpn qaxeikr, pfg ac liixr nipkfafm fit dfir.",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert!(plaintext.text.starts_with("Ciphey is an automatic decryption tool."));
    /// assert_eq!(plaintext.key.as_deref(), Some("P?QGI?MEA?LNOFDX?KRCVSTZW?"));
    /// ```
    monoalphabetic_substitution: MonoalphabeticSubstitutionDecoder,
        aliases ["monoalphabetic", "cryptogram", "aristocrat", "patristocrat"],
        key Some(keys::MONOALPHABETIC_SUBSTITUTION);

    /// Cracks Morbit, Morse code with a digit from 1 to 9 for each pair of dots, dashes and
    /// separators. The key lists the digit of each pair, as far as they are in the message.
    ///
    /// ```
    /// let decoded = ciphey::decoders::morbit("9911485932657275859396");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO WORLD");
    /// assert_eq!(
    ///     plaintext.key.as_deref(),
    ///     Some("..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6")
    /// );
    /// ```
    morbit: MorbitDecoder, aliases [], key None;

    /// Decodes Morse code.
    ///
    /// ```
    /// let decoded = ciphey::decoders::morse(".---- ----. ..--- .-.-.- .---- -.... ---.. .-.-.- ----- .-.-.- .----");
    /// assert_eq!(decoded.plaintext().unwrap().text, "192.168.0.1");
    /// ```
    morse: MorseCodeDecoder, aliases [], key None;

    /// Decodes Multi-tap, the text entry of keypad phones: `44` is H, `555` is L, and `0`
    /// is a space.
    ///
    /// ```
    /// let decoded = ciphey::decoders::multi_tap("44 33 555 555 666 0 9 666 777 555 3");
    /// assert_eq!(decoded.candidates[0].text, "HELLO WORLD");
    /// ```
    multi_tap: MultiTapDecoder, aliases ["multitap", "phone_keypad"], key None;

    /// Decodes text spelled with the NATO phonetic alphabet, the first letter of each code
    /// word: `Hotel Echo Lima Lima Oscar` is `hello`. Words are two spaces apart, as
    /// CyberChef writes them, or their code words are joined with `-`, `/` or `|`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::nato_phonetic("Hotel-Echo-Lima-Lima-Oscar Whiskey-Oscar-Romeo-Lima-Delta");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    nato_phonetic: NatoPhoneticDecoder, aliases ["nato", "phonetic_alphabet", "spelling_alphabet"], key None;

    /// Cracks the Nihilist substitution cipher, which turns letters into the numbers of their row
    /// and column in a keyed 5×5 square and adds the numbers of a repeated key. The numbers can
    /// have separators or not, and those above 99 can be written without the hundred. It tries
    /// dictionary words for the square and the key from 10 numbers, and any square from 25, though
    /// it rarely finds one without a keyword in fewer than 80. The plaintext comes back upper
    /// case. The key is the keyword of the square, or its 25 letters row by row, and the key that
    /// was added. To decrypt with a known key, use
    /// [`nihilist_substitution_with_key`](super::nihilist_substitution_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::nihilist_substitution(
    ///     "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "DYNAMITEWINTERPALACE");
    /// assert_eq!(plaintext.key.as_deref(), Some("square=ZEBRAS, key=RUSSIAN"));
    /// ```
    nihilist_substitution: NihilistSubstitutionDecoder, aliases ["nihilist"], key Some(keys::NIHILIST_SUBSTITUTION);

    /// Finds a message hidden in a null cipher: the first or last letters of the words or
    /// lines of a cover text (an acrostic), every n-th letter, the capital letters, or the
    /// letters after punctuation. The message comes back in capitals without spaces, and
    /// the key names the rule that found it. Ciphey's checks only see messages that split
    /// into dictionary words, unless `Config::regex` is set.
    ///
    /// ```
    /// let decoded = ciphey::decoders::null_cipher(
    ///     "Help Everyone Love Lots Of Wildlife: Observe Raptors, Lizards, Deer.",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLOWORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("first letter of each word"));
    /// ```
    null_cipher: NullCipherDecoder, aliases ["acrostic", "concealment_cipher"], key None;

    /// Decodes character codes written in octal.
    ///
    /// ```
    /// let decoded = ciphey::decoders::octal("150 145 154 154 157 40 167 157 162 154 144");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    octal: OctalDecoder, aliases ["oct"], key None;

    /// Runs an Ook! program, Brainfuck written as pairs of `Ook.`, `Ook?` and `Ook!`, and
    /// returns what it prints. The short form, with only `.`, `?` and `!`, is read too.
    /// Programs that run too long are stopped.
    ///
    /// ```
    /// // `++++++++[>+++++++++++++<-]>.+.` in short Ook!
    /// let decoded = ciphey::decoders::ook(
    ///     ". . . . . . . . . . . . . . . . ! ? . ? . . . . . . . . . . . . . . . . . . . . . . . . . . ? . ! ! ? ! . ? ! . . . ! .",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "hi");
    /// ```
    ook: OokDecoder, aliases ["short_ook"], key None;

    /// Reads the JSON in a Chrome origin trial token: the site, the feature and when the token
    /// expires. The signature isn't checked. [`explain`](crate::agent::explain::explain)
    /// gives each part by itself.
    ///
    /// ```
    /// // Chromium's own test token
    /// let decoded = ciphey::decoders::origin_trial_token(
    ///     "Ap+Q/Qm0ELadZql+dlEGSwnAVsFZKgCEtUZg8idQC3uekkIeSZIY1tftoYdrwhqj7FO5L22sNvkZZnacLvmfNwsAAABZeyJvcmlnaW4iOiAiaHR0cHM6Ly92YWxpZC5leGFtcGxlLmNvbTo0NDMiLCAiZmVhdHVyZSI6ICJGcm9idWxhdGUiLCAiZXhwaXJ5IjogMTQ1ODc2NjI3N30=",
    /// );
    /// assert_eq!(
    ///     decoded.plaintext().unwrap().text,
    ///     r#"{"origin": "https://valid.example.com:443", "feature": "Frobulate", "expiry": 1458766277}"#
    /// );
    /// ```
    origin_trial_token: OriginTrialDecoder, aliases ["origin_trial"], key None;

    /// Decodes atomic numbers to the element symbols that spell the text, in upper case.
    /// Element symbols that stand for ASCII codes come back as those numbers, which
    /// [`decimal`] reads.
    ///
    /// ```
    /// let decoded = ciphey::decoders::periodic_table("32 28 92 16");
    /// assert_eq!(decoded.plaintext().unwrap().text, "GENIUS");
    /// ```
    periodic_table: PeriodicTableDecoder, aliases ["atomic_numbers", "elements"], key None;

    /// Decodes Pig Latin, which moves the consonants a word starts with to its end and adds
    /// `ay`. A word can have been one of several (`opstay` is `stop` or `tops`), and the
    /// likeliest is picked.
    ///
    /// ```
    /// let decoded = ciphey::decoders::pig_latin("ellohay orldway");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    pig_latin: PigLatinDecoder, aliases ["igpay_atinlay"], key None;

    /// Cracks the Playfair cipher, which encrypts pairs of letters with a 5×5 key square.
    /// It needs at least 200 letters, and the search for the square can take a second or
    /// so. The plaintext comes back upper case and with the cipher's X fillers, and the key
    /// is the square, row by row. To decrypt with a known keyword or square, use
    /// [`playfair_with_key`](super::playfair_with_key).
    ///
    /// ```
    /// // 300 letters of Treasure Island, with the square of the keyword TREASURE
    /// let decoded = ciphey::decoders::playfair(
    ///     "RGROSKIQDSTFCYCAMRIREAYRTSRETOROCPFTCEQKQEOXOPCQSRLRRPCPRGAEOPLEATRGCIKRHERPUARDIS\
    ///      XRMRMXAEHOSKGVYDFISTINLFRASICQIZIQXRKDPBRGROEDAWQCYDHORPUAIRORVEHOTRRPEGTSRHKSDICP\
    ///      HKQBFGQLGKHIRSPBRGCIDYRSHOINSGAYBTTFHOHUMENRGEKBESRWDBSGSTTATSPBRGSCNEOTETREASOGMH\
    ///      FHXEPCBSPNRGSISCRTINFGCAEHFTRSEVRGACXENERGCIDYRSHOEKOT",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert!(plaintext.text.starts_with("THENALLOFASUDXDENTHEREWASATREMENDOUSEXPLOSION"));
    /// assert_eq!(plaintext.key.as_deref(), Some("TREASUBCDFGHIKLMNOPQVWXYZ"));
    /// ```
    playfair: PlayfairDecoder, aliases [], key Some(keys::PLAYFAIR);

    /// Cracks the Pollux cipher, Morse code written with digits: each digit stands for a
    /// dot, a dash or the separator between letters (two between words). Ciphey tries the
    /// digit classes that split the text into Morse letters, ranks the readings by English
    /// quadgram statistics and checks the best few. The key is the classes, such as
    /// `. = 1 4 7, - = 2 5 8, x = 3 6 9 0`.
    ///
    /// ```
    /// // "HELLO WORLD" with `. = 1 4 7, - = 2 5 8, x = 3 6 9 0`
    /// let decoded = ciphey::decoders::pollux("7774640754467514028890485358201240751738773");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO WORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some(". = 1 4 7, - = 2 5 8, x = 3 6 9 0"));
    /// ```
    pollux: PolluxDecoder, aliases [], key None;

    /// Decodes the Polybius square cipher: each letter as its row and column in a 5×5
    /// square with I and J in one cell, written as digits (`23` is H) or as letters from
    /// `ABCDE` or `ADFGX`. Also the 6×6 square of A–Z and 0–9, column-row order and the
    /// tap code square. The key says which square and order it took.
    ///
    /// ```
    /// let decoded = ciphey::decoders::polybius("23 15 31 31 34  52 34 42 31 14");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO WORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("5x5 I=J, row-column"));
    /// ```
    polybius: PolybiusDecoder, aliases ["polybius_square"], key None;

    /// Cracks the Porta cipher, a relative of Vigenère with 13 alphabets that swap the two
    /// halves of A to Z. Ciphey finds the key, which can be a long word if the text is short.
    /// Two letters of a key stand for each alphabet (A and B, C and D ...), so the key is the
    /// word that fits, or else the first letter of each pair.
    ///
    /// ```
    /// let decoded = ciphey::decoders::porta("SYNNJSCVRNRLAHUTUKUCVRYRLANY");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "DEFENDTHEEASTWALLOFTHECASTLE");
    /// assert_eq!(plaintext.key.as_deref(), Some("FORTIFICATION"));
    /// ```
    porta: PortaDecoder, aliases ["della_porta"], key None;

    /// Decodes Punycode (RFC 3492), and the `xn--` labels of internationalised domain names
    /// wherever they are in the text.
    ///
    /// ```
    /// let decoded = ciphey::decoders::punycode("https://xn--bcher-kva.example.com/");
    /// assert_eq!(decoded.candidates[0].text, "https://bücher.example.com/");
    /// ```
    punycode: PunycodeDecoder, aliases ["idna"], key None;

    /// Decodes Quoted-Printable (RFC 2045), the encoding of email bodies.
    ///
    /// ```
    /// let decoded = ciphey::decoders::quoted_printable("Cr=C3=A8me br=C3=BBl=C3=A9e =3D burnt cream");
    /// assert_eq!(decoded.candidates[0].text, "Crème brûlée = burnt cream");
    /// ```
    quoted_printable: QuotedPrintableDecoder, aliases ["qp"], key None;

    /// Cracks the rail fence (zigzag) cipher, trying 2 to 9 rails at every offset. If
    /// Ciphey's checks accept none of the 72 arrangements, all of them come back,
    /// unmarked. To decrypt with a known key, use
    /// [`railfence_with_key`](super::railfence_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::railfence("Hoo!el,Wrdl l");
    /// assert_eq!(decoded.plaintext().unwrap().text, "Hello, World!");
    /// ```
    railfence: RailfenceDecoder, aliases ["zigzag"], key Some(keys::RAILFENCE);

    /// Inflates raw DEFLATE (RFC 1951), the compressed data inside zlib and gzip without
    /// their header and checksum, written as Base64 or hex. PHP's `gzdeflate`, .NET's
    /// `DeflateStream` and CyberChef's Raw Deflate write it.
    ///
    /// ```
    /// let decoded = ciphey::decoders::raw_deflate(
    ///     "C8lIVSgszUzOVkgqyi/PU0jLr1DIKs0tKFbIL0stUigBSuckVlUqpOSnAwA=",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "The quick brown fox jumps over the lazy dog");
    /// ```
    raw_deflate: RawDeflateDecoder, aliases ["raw_inflate", "deflate"], key None;

    /// Cracks Redefence, the rail fence cipher whose rails are read off in the order a key
    /// gives. Ciphey tries every order and offset for 3 to 7 rails, ranks them by English
    /// letter statistics and checks the best few. Ordinary rail fences give no candidates:
    /// [`railfence`] cracks those.
    ///
    /// ```
    /// let decoded = ciphey::decoders::redefence("AIVDENWECRLTEERDSOEEFEAOC");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "WEAREDISCOVEREDFLEEATONCE");
    /// assert_eq!(plaintext.key.as_deref(), Some("rails=3, order=3-1-2, offset=0"));
    /// ```
    redefence: RedefenceDecoder, aliases ["keyed_railfence"], key None;

    /// Reverses the text.
    ///
    /// ```
    /// let decoded = ciphey::decoders::reverse("stac");
    /// assert_eq!(decoded.candidates[0].text, "cats");
    /// ```
    reverse: ReverseDecoder, aliases [], key None;

    /// Reverses the letters of each word and keeps the order of the words. The result only
    /// counts as plaintext if the words don't read better in the opposite order, which is what
    /// [`reverse`] gives.
    ///
    /// ```
    /// let decoded = ciphey::decoders::reverse_each_word("olleh dlrow");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    reverse_each_word: ReverseEachWordDecoder, aliases ["reverse_words"], key None;

    /// Cracks ROT18 (ROT13 on the letters, ROT5 on the digits), ROT5 (the digits only) and
    /// ROT5 with the Caesar shift that best fits the letters. The key gives the shifts the
    /// text was encrypted with. Only text whose rotated digits look more like ordinary
    /// numbers than its own (most numbers start with a small digit) is decrypted: other text
    /// gives no candidates, since it is likelier to be Caesar or ROT13 with its numbers left
    /// alone.
    ///
    /// ```
    /// let decoded = ciphey::decoders::rot18("Gur zrrgvat vf ng 6785 va ebbz 959 ba gur frpbaq sybbe");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "The meeting is at 1230 in room 404 on the second floor");
    /// assert_eq!(plaintext.key.as_deref(), Some("letters 13, digits 5"));
    /// ```
    rot18: Rot18Decoder, aliases ["rot5"], key None;

    /// Cracks ROT47 and the other rotations of the 94 printable ASCII characters. To
    /// decrypt with a known rotation, use [`rot47_with_key`](super::rot47_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::rot47("wt{{~ (~#{s");
    /// assert_eq!(decoded.plaintext().unwrap().text, "HELLO WORLD");
    /// ```
    rot47: ROT47Decoder, aliases [], key Some(keys::ROT47);

    /// Decodes ROT8000, the ROT13 of Unicode, which turns English text into Chinese
    /// characters.
    ///
    /// ```
    /// let decoded = ciphey::decoders::rot8000("籑籮籵籵籸 籠籸类籵籭");
    /// assert_eq!(decoded.plaintext().unwrap().text, "Hello World");
    /// ```
    rot8000: ROT8000Decoder, aliases [], key None;

    /// Cracks route transpositions: the scytale, the Caesar box and the route ciphers,
    /// which write the text into a grid of columns and read it off by columns, by
    /// columns alternately down and up, by rows or in a spiral. Ciphey tries 2 to 20
    /// columns and every route, ranks the readings by English quadgram statistics and
    /// checks the best few. Text that no reading turns into English gives no candidates.
    ///
    /// ```
    /// // "HELLOWORLD" written in rows of 4 letters and read off column by column
    /// let decoded = ciphey::decoders::route_transposition("HOLEWDLOLR");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLOWORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("4 columns"));
    /// ```
    route_transposition: RouteTranspositionDecoder,
        aliases ["scytale", "caesar_box", "route_cipher"], key None;

    /// Decodes text written in runes: the Elder Futhark, and the other letters of the
    /// Unicode Runic block. A rune with several readings, such as `ᚲ` for c and k, gets the
    /// one that makes an English word.
    ///
    /// ```
    /// let decoded = ciphey::decoders::runic("ᚺᛖᛚᛚᛟ ᚹᛟᚱᛚᛞ");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    runic: RunicDecoder, aliases ["futhark", "elder_futhark", "runes"], key None;

    /// Cracks the skip cipher (jump cipher, decimation), which reads every n-th letter of
    /// the text, going round until all of them are read. Ciphey tries every skip, ranks the
    /// readings by English letter statistics and checks the best few.
    ///
    /// ```
    /// let decoded = ciphey::decoders::skip("HLODLWLEOR");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLOWORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("skip=3, start=0"));
    /// ```
    skip: SkipDecoder, aliases ["skip_cipher", "jump_cipher", "decimation"], key None;

    /// Cracks Soundex codes, the first letter of a word and three digits for the consonants
    /// after it. Many words share a code, so the plaintext is a guess: the likeliest English
    /// sentence comes first, and some of its words can be wrong.
    ///
    /// ```
    /// let decoded = ciphey::decoders::soundex("H400 W643");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    soundex: SoundexDecoder, aliases ["american_soundex"], key None;

    /// Decodes the Standard Galactic Alphabet (Commander Keen, Minecraft's enchanting
    /// table) written with look-alike Unicode symbols, as LingoJam's translator and
    /// Python Ciphey write it. Capitals, digits and punctuation are kept.
    ///
    /// ```
    /// let decoded = ciphey::decoders::standard_galactic_alphabet("⍑ᒷꖎꖎ𝙹 ∴𝙹∷ꖎ↸");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    standard_galactic_alphabet: StandardGalacticAlphabetDecoder,
        aliases ["galactic", "sga", "enchanting_table"], key None;

    /// Decodes Morse code or binary written with other symbols, trying every way of
    /// mapping up to four symbols onto them. Ciphey calls this decoder
    /// `simplesubstitution`; the simple substitution cipher of the textbooks, where each
    /// letter stands for another, is [`monoalphabetic_substitution`].
    ///
    /// ```
    /// // "hello" in binary, with A for 0 and B for 1
    /// let decoded = ciphey::decoders::symbol_substitution("ABBABAAAABBAABABABBABBAAABBABBAAABBABBBB");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello");
    /// ```
    symbol_substitution: SubstitutionGenericDecoder, aliases ["substitution_generic"], key None;

    /// Decodes T9 predictive text, where every letter is its phone keypad key pressed once
    /// (`2` for ABC … `9` for WXYZ). Each word is looked up in an English dictionary, so
    /// the most likely readings come back, best first. For keys pressed several times
    /// (`44 33 555`), use [`multi_tap`].
    ///
    /// ```
    /// let decoded = ciphey::decoders::t9("43556 96753");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    ///
    /// // Words that share keys come back best first: 4663 is GOOD, GONE, HOME and HOOD
    /// let decoded = ciphey::decoders::t9("4663 6676464");
    /// assert_eq!(decoded.candidates[0].text, "good morning");
    /// ```
    t9: T9Decoder, aliases ["predictive_text"], key None;

    /// Decodes tap code (knock code): each letter is its row and column in a 5×5 square with
    /// K sent as C, written as `row,col` pairs or as knocks such as `.. ...`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::tap_code("2,3 1,5 3,1 3,1 3,4  5,2 3,4 4,2 3,1 1,4");
    /// assert_eq!(decoded.candidates[0].text, "HELLO WORLD");
    /// ```
    tap_code: TapCodeDecoder, aliases ["knock_code", "knock"], key None;

    /// Cracks the Trifid cipher, which mixes up the layers, rows and columns that letters have
    /// in a keyed 3×3×3 cube. It tries keywords from about 16 letters, and any cube from 200,
    /// which can take a second or two. The 27th symbol of the cube is one of `+#_*&@$%.` that
    /// the text has, or a full stop. The key is the keyword, or the cube layer by layer, and the
    /// period, unless the whole message is one block. To decrypt with a known key, use
    /// [`trifid_with_key`](super::trifid_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::trifid("EYMXV UCRYY YYEAY VYOVV XITDP ATHE");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "TRIFIDSAREFRACTIONATEDCIPHERS");
    /// assert_eq!(plaintext.key.as_deref(), Some("EXTRAORDINARY, period=10"));
    /// ```
    trifid: TrifidDecoder, aliases [], key Some(keys::TRIFID);

    /// Cracks the Trithemius cipher, or progressive Caesar, which shifts every letter by one
    /// more than the letter before it. Ciphey tries every start and step, and counts either
    /// the letters only or every character.
    ///
    /// ```
    /// let decoded = ciphey::decoders::trithemius("HFNOS BUYTM");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELLO WORLD");
    /// assert_eq!(plaintext.key.as_deref(), Some("start=0, step=+1"));
    /// ```
    trithemius: TrithemiusDecoder, aliases ["progressive_caesar"], key None;

    /// Decodes Twin Hex, which writes every pair of characters as a base-36 number of up to three
    /// digits. It isn't hexadecimal.
    ///
    /// ```
    /// let decoded = ciphey::decoders::twin_hex("5dx5os5uo6i764s51c");
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    twin_hex: TwinHexDecoder, aliases [], key None;

    /// Cracks the two-square cipher, or double Playfair, which encrypts pairs of letters with
    /// two keyed 5×5 squares, one above the other or side by side. It tries well-known
    /// keywords from 18 letters, dictionary words from 40, and any squares from 200, which can
    /// take a second or two. The plaintext comes back upper case and without spaces. The key is
    /// the two keywords, or the two squares row by row, and how the squares are placed. To
    /// decrypt with known keywords, use [`two_square_with_key`](super::two_square_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::two_square("HEDLXWSDJYANHOTKDG");
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "HELPMEOBIWANKENOBI");
    /// assert_eq!(plaintext.key.as_deref(), Some("EXAMPLE KEYWORD, vertical"));
    /// ```
    two_square: TwoSquareDecoder, aliases ["double_playfair"], key Some(keys::TWO_SQUARE);

    /// Decodes Unicode escapes: `\u00e9`, `\u{1F600}`, `%u00E9`, `U+00E9` and similar.
    ///
    /// ```
    /// let decoded = ciphey::decoders::unicode_escapes(r"\u0043\u0061\u0066\u00E9\u0020\u2615");
    /// assert_eq!(decoded.candidates[0].text, "Café ☕");
    /// ```
    unicode_escapes: UnicodeEscapeDecoder, aliases ["unicode_escape"], key None;

    /// Decodes Unicode "fancy text", letters and digits written with look-alike Unicode
    /// characters: mathematical bold, italic, script, fraktur, double-struck and
    /// monospace, fullwidth, circled, squared, small capitals, superscripts and regional
    /// indicators. Other characters are kept.
    ///
    /// ```
    /// let decoded = ciphey::decoders::unicode_fancy_text("𝐡𝐞𝐥𝐥𝐨 𝐰𝐨𝐫𝐥𝐝");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    unicode_fancy_text: UnicodeFancyTextDecoder, aliases ["fancy_text", "fancy_font"], key None;

    /// Decodes upside-down (flipped) text: letters, digits and punctuation marks turned by
    /// 180° with look-alike Unicode characters, and written backwards.
    ///
    /// ```
    /// let decoded = ciphey::decoders::upside_down_text("pꞁɹoʍ oꞁꞁǝɥ");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    upside_down_text: UpsideDownTextDecoder, aliases ["upside_down", "flipped_text"], key None;

    /// Decodes URL (percent) encoding.
    ///
    /// ```
    /// let decoded = ciphey::decoders::url("hello%20world%21");
    /// assert_eq!(decoded.candidates[0].text, "hello world!");
    /// ```
    url: URLDecoder, aliases ["percent_encoding", "urlencode"], key None;

    /// Decodes UTF-16 text that an earlier step turned into one character per byte, such as
    /// the Base64 of a PowerShell `-EncodedCommand`. The key is the byte order, `LE` or
    /// `BE`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::utf16(
    ///     "W\0r\0i\0t\0e\0-\0O\0u\0t\0p\0u\0t\0 \0'\0h\0e\0l\0l\0o\0 \0w\0o\0r\0l\0d\0'\0",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "Write-Output 'hello world'");
    /// assert_eq!(decoded.candidates[0].key.as_deref(), Some("LE"));
    /// ```
    utf16: Utf16Decoder, aliases [], key None;

    /// Decodes UTF-7, which writes characters outside ASCII as Base64 between `+` and `-`,
    /// and the variant of IMAP folder names, which starts with `&` (`&U,BTFw-`).
    ///
    /// ```
    /// let decoded = ciphey::decoders::utf7("Hi Mom -+Jjo--!");
    /// assert_eq!(decoded.candidates[0].text, "Hi Mom -☺-!");
    /// ```
    utf7: Utf7Decoder, aliases ["imap_utf7"], key None;

    /// Decodes Uuencode, with or without its `begin` and `end` lines.
    ///
    /// ```
    /// let decoded = ciphey::decoders::uuencode("begin 644 hello.txt\n+:&5L;&\\@=V]R;&0`\n`\nend\n");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    uuencode: UuencodeDecoder, aliases ["uu"], key None;

    /// Cracks the Vigenère cipher: Ciphey finds the key length and the key from the letter
    /// statistics. To decrypt with a known key, use
    /// [`vigenere_with_key`](super::vigenere_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::vigenere(
    ///     "Altd hlbe tg lrncmwxpo kpxs evl ztrsuicp qptspf. Ivplyprr th pw clhoic pozc",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "This text is encrypted with the vigenere cipher. Breaking it is rather easy",
    /// );
    /// assert_eq!(plaintext.key.as_deref(), Some("HELLO"));
    /// ```
    vigenere: VigenereDecoder, aliases ["vigenère"], key Some(keys::VIGENERE);

    /// Cracks the Vigenère autokey (autoclave) cipher, whose key is a short primer
    /// followed by the plaintext itself. Ciphey finds primers of 1 to 15 letters from the
    /// letter statistics, given at least 20 letters and about 6 per primer letter. The key
    /// is the primer. To decrypt with a known primer, use
    /// [`vigenere_autokey_with_key`](super::vigenere_autokey_with_key).
    ///
    /// ```
    /// let decoded = ciphey::decoders::vigenere_autokey(
    ///     "Wicf qi tf xhx hsh ztjsbnvnzs uxxew fmuzqjub guw belox buk fht, fht dlc krb a grrvv.",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
    /// );
    /// assert_eq!(plaintext.key.as_deref(), Some("KEY"));
    /// ```
    vigenere_autokey: VigenereAutokeyDecoder,
        aliases ["vigenère_autokey", "autokey", "autoclave"],
        key Some(keys::VIGENERE_AUTOKEY);

    /// Runs a program in Whitespace, the language made of spaces, tabs and line feeds, and
    /// returns what it prints. Also reads programs written with the letters `S`, `T` and `L`
    /// (or `N`), and ones hidden at the ends of another text's lines. Programs that run too
    /// long are stopped.
    ///
    /// ```
    /// let decoded = ciphey::decoders::whitespace("   \t\t \t   \n\t\n     \t\t \t  \t\n\t\n  \n\n\n");
    /// assert_eq!(decoded.candidates[0].text, "hi");
    /// ```
    whitespace: WhitespaceDecoder, aliases [], key None;

    /// Finds the words hidden in a word search: a grid of letters with English words in straight
    /// lines, in any of the eight directions. The rows can be on lines of their own or run
    /// together. Short words that a grid of random letters has as well are left out. The key is
    /// the number of columns.
    ///
    /// ```
    /// let decoded = ciphey::decoders::word_search(
    ///     "GIASFCLFUBREHBERNPBCUWCJJCSOEMERIWLSNOTELEKSTMYY\
    ///      RLXEPMONSTERMPTOPMDITMIEMAIOJHITSCIGARSUXRCOCDCW",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "SPRING SKELETONS MONSTER CIGARS");
    /// assert_eq!(plaintext.key.as_deref(), Some("columns=16"));
    /// ```
    word_search: WordSearchDecoder, aliases ["wordsearch", "word_find", "word_puzzle"], key None;

    /// Cracks XOR with a repeating key of 2 to 40 bytes, given as hex, Base64 or raw bytes.
    /// To decrypt with a known key, use
    /// [`xor_repeating_key_with_key`](super::xor_repeating_key_with_key).
    ///
    /// ```
    /// // Cryptopals set 1 challenge 5
    /// let decoded = ciphey::decoders::xor_repeating_key(
    ///     "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(
    ///     plaintext.text,
    ///     "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal",
    /// );
    /// assert_eq!(plaintext.key.as_deref(), Some("ICE"));
    /// ```
    xor_repeating_key: XorRepeatingKeyDecoder, aliases [], key Some(keys::XOR_REPEATING_KEY);

    /// Cracks XOR with a single-byte key, given as hex, Base64 or raw bytes. To decrypt
    /// with a known key, use [`xor_single_byte_with_key`](super::xor_single_byte_with_key).
    ///
    /// ```
    /// // Cryptopals set 1 challenge 3
    /// let decoded = ciphey::decoders::xor_single_byte(
    ///     "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736",
    /// );
    /// let plaintext = decoded.plaintext().unwrap();
    /// assert_eq!(plaintext.text, "Cooking MC's like a pound of bacon");
    /// assert_eq!(plaintext.key.as_deref(), Some("0x58"));
    /// ```
    xor_single_byte: XorSingleByteDecoder, aliases [], key Some(keys::XOR_SINGLE_BYTE);

    /// Decodes Xxencode, which is Uuencode with the alphabet `+-0-9A-Za-z`, with or without
    /// its `begin` and `end` lines.
    ///
    /// ```
    /// let decoded = ciphey::decoders::xxencode("begin 644 hello.txt\n9O4JgP4wURqxmP4E+\n+\nend\n");
    /// assert_eq!(decoded.candidates[0].text, "hello world");
    /// ```
    xxencode: XxencodeDecoder, aliases ["xx"], key None;

    /// Decompresses an XZ file, or a legacy `.lzma` (LZMA-alone) one, written as Base64,
    /// hex or raw bytes. For a `.lzma` file the key is `LZMA-alone`.
    ///
    /// ```
    /// // Python: base64.b64encode(lzma.compress(b"The quick brown fox jumps over the lazy dog"))
    /// let decoded = ciphey::decoders::xz(
    ///     "/Td6WFoAAATm1rRGAgAhARYAAAB0L+WjAQAqVGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZwAAxKFK5cK4XlsAAUMrrVBuVx+2830BAAAAAARZWg==",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "The quick brown fox jumps over the lazy dog");
    /// ```
    xz: XzDecoder, aliases ["lzma"], key None;

    /// Decodes yEnc, the 8-bit encoding of binary files on Usenet: messages with their
    /// `=ybegin` and `=yend` lines, the Base64 of one, or only the encoded lines. The
    /// characters U+0000 to U+00FF stand for the encoded bytes.
    ///
    /// ```
    /// let decoded = ciphey::decoders::yenc(
    ///     "=ybegin line=128 size=11 name=hello.txt\r\n\
    ///      \u{92}\u{8F}\u{96}\u{96}\u{99}J\u{A1}\u{99}\u{9C}\u{96}\u{8E}\r\n\
    ///      =yend size=11 crc32=0d4a1185\r\n",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "hello world");
    /// ```
    yenc: YencDecoder, aliases ["yencode"], key None;

    /// Decodes the 01248 (Yunying, 云影) cipher: each letter is digits 1, 2, 4 and 8 that add
    /// up to its place in the alphabet, and `0` separates the letters. The output is
    /// unspaced upper case.
    ///
    /// ```
    /// // CTF Wiki's example: 88421 is 8+8+4+2+1 = 23, W
    /// let decoded = ciphey::decoders::yunying("8842101220480224404014224202480122");
    /// assert_eq!(decoded.candidates[0].text, "WELLDONE");
    /// ```
    yunying: YunyingDecoder, aliases ["01248"], key None;

    /// Decodes Z85, ZeroMQ's Base85.
    ///
    /// ```
    /// let decoded = ciphey::decoders::z85("nm=QNzY&b1A+]nf");
    /// assert_eq!(decoded.candidates[0].text, "Hello World!");
    /// ```
    z85: Z85Decoder, aliases [], key None;

    /// Removes the combining marks piled on every character of Zalgo (cursed, glitch) text.
    ///
    /// ```
    /// let decoded = ciphey::decoders::zalgo_text(
    ///     "h\u{300}\u{30d}e\u{307}\u{321}l\u{30e}\u{31b}l\u{315}\u{32f}o\u{31c}\u{336}",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "hello");
    /// ```
    zalgo_text: ZalgoTextDecoder, aliases ["zalgo", "cursed_text", "glitch_text"], key None;

    /// Reads a message hidden as zero-width Unicode characters in a cover text, or in a
    /// bare run of them: binary with or without a byte separator (as Steganographr
    /// writes it), 330k's Unicode steganography, zwsp-steg and zero-width-lib. Only the
    /// hidden message comes back, and the key names the scheme.
    ///
    /// ```
    /// // The bits of "hi", U+200B for 0 and U+200C for 1, with U+200D between the bytes
    /// let decoded = ciphey::decoders::zero_width(
    ///     "Nothing\u{200b}\u{200c}\u{200c}\u{200b}\u{200c}\u{200b}\u{200b}\u{200b}\u{200d}\
    ///      \u{200b}\u{200c}\u{200c}\u{200b}\u{200c}\u{200b}\u{200b}\u{200c} to see here",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "hi");
    /// assert_eq!(decoded.candidates[0].key.as_deref(), Some("separator U+200D, U+200B=0"));
    /// ```
    zero_width: ZeroWidthDecoder, aliases ["zero_width_steganography", "zwsp"], key None;

    /// Inflates a zlib stream (RFC 1950) written as Base64 or hex, including git objects
    /// and Flask session cookies. For a git object the key is its type, such as
    /// `git blob`.
    ///
    /// ```
    /// let decoded = ciphey::decoders::zlib(
    ///     "eJwLyUhVKCzNTM5WSCrKL89TSMuvUMgqzS0oVsgvSy1SKAFK5yRWVSqk5KcDAFvcD9o=",
    /// );
    /// assert_eq!(decoded.candidates[0].text, "The quick brown fox jumps over the lazy dog");
    /// ```
    zlib: ZlibDecoder, aliases [], key None;

    /// Decompresses Zstandard (`zstd`, RFC 8878) written as Base64 (`KLUv/…`), as hex
    /// (`28b52ffd…`) or as raw bytes, including data with several frames.
    ///
    /// ```
    /// let decoded = ciphey::decoders::zstandard(
    ///     "KLUv/SArWQEAVGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==",
    /// );
    /// assert_eq!(decoded.plaintext().unwrap().text, "The quick brown fox jumps over the lazy dog");
    /// ```
    zstandard: ZstandardDecoder, aliases ["zstd"], key None;
}
