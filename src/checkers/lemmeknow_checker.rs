use super::checker_type::{Check, Checker};
use crate::checkers::checker_result::CheckResult;
use crate::checkers::english::is_known_word as is_english_word;
use gibberish_or_not::Sensitivity;
use once_cell::sync::Lazy;
use pywhat::{Identifier, Match, RegexEntry};
use regex::Regex;

/// Patterns rarer than this are ignored: they match too much ordinary text.
const MIN_RARITY: f64 = 0.1;

/// The LemmeKnow Checker checks if the text matches a known Regex pattern: one of pyWhat's,
/// through its Rust crate. It is named after lemmeknow, the Rust port of pyWhat it used first.
/// This is the struct for it.
pub struct LemmeKnow;

/// pyWhat's patterns that the checker leaves out, by tag or by name. Most only check which
/// characters a text uses and how long it is, so they match decoder junk and encoded text:
/// every SHA-1 hash is a "Bitly Secret Key", and Caesar shifts such as `BYFFIQILFX` are
/// Amazon product numbers. pyWhat tags those "Charset Only", and the others are here.
/// See <https://github.com/bee-san/Ciphey/issues/1031>.
const EXCLUDED: [&str; 13] = [
    pywhat::CHARSET_ONLY,
    // One digit string in ten passes a card number's check digit
    "Credit Card",
    "Phone Number",
    // Any 64 bytes in Base64
    "Azure Cosmos DB Key",
    // Every UUID, and every Caesar shift of one: it takes any letters, not only hex
    "Anypoint Platform Client ID",
    "Bitcoin Cash (BCH) Wallet Address",
    "Litecoin (LTC) Wallet Address",
    "Ripple (XRP) Wallet Address",
    "Dogecoin (DOGE) Wallet Address",
    // Two letters and then letters and digits: `6L` and 38, `EA` and 190 or more, `o-` and
    // 10 to 32. A Vigenère key that happened to start a long Base64-like string with `EA`
    // ended a search as a "Facebook Access Token".
    "Google ReCaptcha API Key",
    "Facebook Access Token",
    "Amazon Web Services Organization Identifier",
    // An encoding that the JWT decoder decodes, not plaintext: taking the token as the
    // answer would stop the search before the payload is decoded
    "JSON Web Token (JWT)",
];

/// pyWhat's name for its URL pattern. It also matches anything shaped like a domain,
/// such as `L.bo?>HoPMP` or `flag{...}`, so a URL is only accepted with a scheme or `www.`.
const URL: &str = "Uniform Resource Locator (URL)";

/// Shown for the generic CTF flag pattern; the same name as pyWhat's own flag pattern.
const CTF_FLAG: &str = "Capture The Flag (CTF) Flag";

/// Symbols, besides ASCII letters and digits, that the prefix of a flag may have after its first
/// letter: `AXO-{...}`, `flag:{...}`, `n00b_ctf{...}`.
const FLAG_PREFIX_SYMBOLS: &str = "_-.:";

/// Those that aren't part of a word.
const FLAG_PREFIX_PUNCTUATION: [char; 3] = ['-', '.', ':'];

/// Whether `text` is a flag in any CTF's format, such as `picoCTF{...}` or `AXO-{...}`:
/// `^[A-Za-z][A-Za-z0-9_.:-]{1,19}\{[^{}\n]{1,200}\}$`. pyWhat only knows the
/// formats of some CTFs.
///
/// Written out by hand because the regex crate compiles a bounded repeat of a Unicode
/// class like `[^{}\n]{1,200}` into hundreds of states, which took longer than the rest of
/// a short search.
fn matches_flag_pattern(text: &str) -> bool {
    let Some((prefix, rest)) = text.split_once('{') else {
        return false;
    };
    let Some(contents) = rest.strip_suffix('}') else {
        return false;
    };
    let mut prefix_chars = prefix.chars();
    prefix_chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && (2..=20).contains(&prefix.len())
        && prefix_chars.all(|c| c.is_ascii_alphanumeric() || FLAG_PREFIX_SYMBOLS.contains(c))
        && !contents.contains(['{', '}', '\n'])
        && (1..=200).contains(&contents.chars().count())
}

/// Flag prefixes that are a flag word on their own (lower case). With `ctf` and `flag`,
/// they cover every flag format that pyWhat knows.
const FLAG_PREFIXES: [&str; 6] = ["htb", "thm", "hackthebox", "tryhackme", "seccon", "flag"];

/// Whether `text` is shaped like a CTF flag, `prefix{...}`, whatever its prefix.
pub fn is_ctf_flag_shaped(text: &str) -> bool {
    matches_flag_pattern(text.trim())
}

/// Whether `text` is shaped like a CTF flag, `prefix{...}`, and its prefix has a flag word,
/// like `picoCTF{...}`, `HTB{...}` or `flag{...}`. Decoders with few keys check such a
/// candidate first.
pub(crate) fn is_marked_ctf_flag(text: &str) -> bool {
    let text = text.trim();
    matches_flag_pattern(text) && flag_prefix_has_marker(&flag_prefix(text))
}

/// Whether `text` is shaped like a CTF flag but its prefix has no flag word (see
/// `flag_prefix_has_marker`), like `SEKAI{...}`.
///
/// Such a flag can't be told apart from a Caesar shift, Atbash or Vigenère encryption of
/// one (`FRXNV{...}` is ROT13 of `SEKAI{...}`), since those keep a flag's shape. So the
/// input itself, and the output of those ciphers, isn't taken as a flag on its shape
/// alone; a crib (`--regex 'SEKAI\{'`) finds these.
///
/// A prefix with punctuation only counts if there is a [hash](flag_contents_are_hex) behind it. A
/// text like `note:{come at once}` is often a sentence, which the English checker knows, and
/// `AXO-{CIPHER_TITAN}` is only taken for its [words](flag_contents_are_words), which no other shift
/// has.
pub fn is_unmarked_ctf_flag(text: &str) -> bool {
    let text = text.trim();
    matches_flag_pattern(text)
        && !flag_prefix_has_marker(&flag_prefix(text))
        && (!has_punctuated_prefix(text) || has_hex_in_braces(text))
}

/// Whether the prefix of the flag `text` has punctuation in it, like `AXO-{...}`.
pub(crate) fn has_punctuated_prefix(text: &str) -> bool {
    flag_prefix(text).contains(FLAG_PREFIX_PUNCTUATION)
}

/// Whether the [contents](flag_contents_are_hex) of the flag `text` are a long hex number.
fn has_hex_in_braces(text: &str) -> bool {
    text.split_once('{')
        .is_some_and(|(_, rest)| flag_contents_are_hex(rest.trim_end_matches('}')))
}

/// Whether `text` is a flag without a flag word in its prefix that only passes because of the
/// [long hex number](flag_contents_are_hex) in it. ROT5 of that number is one too, so a decoder
/// that changes digits can't tell from it that it is right.
pub(crate) fn is_unmarked_hex_flag(text: &str) -> bool {
    let text = text.trim();
    is_unmarked_ctf_flag(text) && has_hex_in_braces(text)
}

/// Symbols, besides ASCII letters and digits, that a flag without a flag word in its
/// prefix may contain.
const FLAG_CONTENT_SYMBOLS: &str = "_-!?.@$#&+'";

/// Whether `text` is a CTF flag in any format.
///
/// A Caesar shift or Atbash keeps the shape of a flag, so `synt{guvf_vf_gur_synt}` (ROT13
/// of `flag{this_is_the_flag}`) matches the pattern too. A prefix that is a shift, an
/// Atbash, or a shift of an Atbash of a flag word is taken as an encoded flag and
/// rejected, so the search goes on and the decoder finds the real one.
///
/// Without a flag word in the prefix, the contents may only be letters, digits and
/// [`FLAG_CONTENT_SYMBOLS`]: ROT47 turns letters into braces and other symbols, so its
/// junk often has a flag's shape (`zw{~|~vw|}`).
pub(crate) fn is_ctf_flag(text: &str) -> bool {
    let text = text.trim();
    if !matches_flag_pattern(text) {
        return false;
    }
    let prefix = flag_prefix(text);
    if flag_prefix_has_marker(&prefix) {
        return true;
    }
    let contents = &text[prefix.len() + 1..text.len() - 1];
    if !contents
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || FLAG_CONTENT_SYMBOLS.contains(c))
    {
        return false;
    }
    let atbash: String = prefix.chars().map(|c| map_letter(c, |l| 25 - l)).collect();
    let encoded_marker = [&prefix, &atbash].iter().any(|prefix| {
        (1..26).any(|shift| {
            let rotated: String = prefix
                .chars()
                .map(|c| map_letter(c, |l| (l + shift) % 26))
                .collect();
            flag_prefix_has_marker(&rotated)
        }) || flag_prefix_has_marker(prefix)
    });
    !encoded_marker && (flag_contents_are_words(contents) || flag_contents_are_hex(contents))
}

/// The fewest hex digits that [`flag_contents_are_hex`] takes.
const MIN_FLAG_HEX_DIGITS: usize = 16;

/// The fewest of those digits that are letters.
const MIN_FLAG_HEX_LETTERS: usize = 4;

/// Whether a flag's contents are a long hex number, such as an MD5 or SHA-256 hash or a UUID:
/// `CLV{43b4acdcbb71c75d1b69fbb80279732b}`.
///
/// Atbash, Vigenère or nearly any Caesar shift of such a flag has letters after `f` in its
/// contents, so hex shows that the letters weren't changed. Only a small shift can keep it hex,
/// mostly by one, if there is no `f` (or no `a`) in it. It takes a few letters: `SEKAI{7e1b9e3a}` is too short,
/// and digits alone say nothing about the prefix (wrong ROT47 and railfence keys make `wyv{...}`
/// out of digits). Real hex numbers are written in one case.
fn flag_contents_are_hex(contents: &str) -> bool {
    let count = |matches: fn(&u8) -> bool| contents.bytes().filter(matches).count();
    let digits = count(u8::is_ascii_digit);
    let lower = count(|b| matches!(b, b'a'..=b'f'));
    let upper = count(|b| matches!(b, b'A'..=b'F'));
    let hyphens = count(|b| *b == b'-');
    let letters = lower + upper;
    digits > 0
        && (lower == 0 || upper == 0)
        && letters >= MIN_FLAG_HEX_LETTERS
        && digits + letters >= MIN_FLAG_HEX_DIGITS
        && digits + letters + hyphens == contents.len()
}

/// Whether a flag's contents read as words once leetspeak is undone, and better than any
/// Caesar shift or Atbash of them: `y0u_f0und_m3` is "you found me", `sp4rkl3s`
/// "sparkles", `w3ll_d0ne!` "well done".
///
/// A flag without a flag word in its prefix needs this: a Caesar shift, Atbash or
/// Vigenère of one keeps its shape but not its words (`QCIYG{u3ja0kc_r0_q3i41}` is a
/// Caesar shift of `SEKAI{y0u_f0und_m3}`; `NZFVD{t0p_a0piy_h3}` another, with two words by
/// chance), and wrong ROT47 and railfence keys make flag-shaped junk out of digits
/// (`wyv{wxwwwyvvyzyvxvy}`). Random contents don't pass, and hex only if it is long (see
/// [`flag_contents_are_hex`]); a crib (`--regex 'SEKAI\{'`) finds those.
fn flag_contents_are_words(contents: &str) -> bool {
    let score = word_letters(contents);
    if score * 2 < letters_in(contents) || !has_long_word(contents) {
        return false;
    }
    let atbash: String = contents
        .chars()
        .map(|c| map_any_letter(c, |l| 25 - l))
        .collect();
    [contents, &atbash].iter().all(|variant| {
        (1..26).all(|shift| {
            let shifted: String = variant
                .chars()
                .map(|c| map_any_letter(c, |l| (l + shift) % 26))
                .collect();
            word_letters(&shifted) <= score
        }) && (*variant == contents || word_letters(variant) <= score)
    })
}

/// The parts of flag contents between `_`, `-`, `.`, `!`, `?` and spaces, except numbers.
fn flag_parts(contents: &str) -> impl Iterator<Item = &str> {
    contents
        .split(['_', '-', '.', '!', '?', ' '])
        .filter(|part| !part.is_empty() && !part.bytes().all(|b| b.is_ascii_digit()))
}

/// The leetspeak reading of `part` that is a word, if any (`1` is `i` or `l`).
fn part_as_word(part: &str) -> Option<String> {
    ['i', 'l']
        .iter()
        .map(|&one| unleet(part, one))
        .find(|word| is_english_word(word))
}

/// How many characters of the parts of `contents` are in parts that are words.
fn word_letters(contents: &str) -> usize {
    flag_parts(contents)
        .filter(|part| part_as_word(part).is_some())
        .map(|part| part.chars().count())
        .sum()
}

/// How many characters the parts of `contents` have.
fn letters_in(contents: &str) -> usize {
    flag_parts(contents).map(|part| part.chars().count()).sum()
}

/// Whether one of the parts of `contents` is a word of three letters or more: short words
/// alone are chance (`spovwuot{my}` came out of a wrong railfence key).
fn has_long_word(contents: &str) -> bool {
    flag_parts(contents)
        .filter_map(part_as_word)
        .any(|word| word.chars().count() >= 3)
}

/// Applies `f` to the alphabet position (0 to 25) of an ASCII letter of either case.
fn map_any_letter(c: char, f: impl Fn(u8) -> u8) -> char {
    match c {
        'a'..='z' => (b'a' + f(c as u8 - b'a')) as char,
        'A'..='Z' => (b'A' + f(c as u8 - b'A')) as char,
        _ => c,
    }
}

/// `part` in lower case with leetspeak digits and symbols turned into the letters they
/// stand for, `1` into `one`.
fn unleet(part: &str, one: char) -> String {
    part.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => one,
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// The lower-cased part of a flag before its `{`.
fn flag_prefix(flag: &str) -> String {
    flag.split('{')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Whether a lower-case flag prefix has a flag word: it ends in `ctf` (`picoctf`,
/// `ductf`, `ctf2024`) or `flag`, starts with `flag`, or is one of [`FLAG_PREFIXES`].
/// Only whole prefixes and their ends count: `htb` inside `ohtbj00m3` is chance.
///
/// With punctuation only `flag-{...}` and `flag:{...}` do. The words of three letters come out of
/// junk: 6 of 400 texts like `muv-{4RVdGwjd1wzP}` had a key that made `thm-`, `htb-` or `ctf-` of
/// them, and a transposition gave `xhJnaMlJqqCj-cTf{...}`.
fn flag_prefix_has_marker(prefix: &str) -> bool {
    if prefix.contains(FLAG_PREFIX_PUNCTUATION) {
        return prefix.trim_end_matches(FLAG_PREFIX_PUNCTUATION) == "flag";
    }
    let word = prefix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_');
    word.ends_with("ctf")
        || word.ends_with("flag")
        || word.starts_with("flag")
        || FLAG_PREFIXES.contains(&word)
}

/// Applies `f` to the alphabet position (0 to 25) of a lower-case ASCII letter.
fn map_letter(c: char, f: impl Fn(u8) -> u8) -> char {
    if c.is_ascii_lowercase() {
        (b'a' + f(c as u8 - b'a')) as char
    } else {
        c
    }
}

impl Check for Checker<LemmeKnow> {
    fn new() -> Self {
        Checker {
            // TODO: Update fields with proper values
            name: "LemmeKnow Checker",
            description: "Uses pyWhat to check for regex matches",
            link: "https://github.com/bee-san/pyWhat",
            tags: vec!["lemmeknow", "regex"],
            expected_runtime: 0.01,
            popularity: 1.0,
            lemmeknow_config: Identifier::default()
                .min_rarity(MIN_RARITY)
                .exclude_tags(&EXCLUDED),
            sensitivity: Sensitivity::Medium, // Default to Medium sensitivity
            _phantom: std::marker::PhantomData,
        }
    }

    fn check(&self, text: &str) -> CheckResult {
        let description = identify(&self.lemmeknow_config, text);
        CheckResult {
            is_identified: description.is_some(),
            text: text.to_owned(),
            checker_name: self.name,
            checker_description: self.description,
            description: description.unwrap_or_default(),
            link: self.link,
        }
    }

    fn with_sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    fn get_sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

/// pyWhat's matches for `text`, leaving out the whitespace around it.
///
/// The patterns are anchored (`^...$`), so the line break at the end of a pasted line or a
/// file hid the format: `192.168.0.1\n` wasn't an IP address, and the search went on to
/// decode it into `a 3 cry a`.
pub(crate) fn matches(identifier: &Identifier, text: &str) -> Vec<Match> {
    identifier.identify_whole(text.trim())
}

/// What `identifier` (pyWhat) or the CTF flag pattern identify `text` as, if anything.
/// Whitespace around the text doesn't count.
///
/// Text with control characters other than tabs and line breaks isn't plaintext of any
/// format, and is a fifth of what a search checks (wrong decoders' bytes), so it skips
/// pyWhat's regexes.
pub(crate) fn identify(identifier: &Identifier, text: &str) -> Option<String> {
    if has_control_characters(text) {
        return None;
    }
    matches(identifier, text)
        .iter()
        .map(|found| found.regex)
        .find(|entry| is_trusted_match(entry, text))
        .map(format_data_result)
        .or_else(|| is_ctf_flag(text).then(|| CTF_FLAG.to_string()))
        .or_else(|| identify_idn(text))
}

/// Whether `text` has a control character other than a tab or line break: C0 controls,
/// DEL, or C1 controls (U+0080 to U+009F, which decoders' bytes become as Latin-1).
pub(crate) fn has_control_characters(text: &str) -> bool {
    text.as_bytes()
        .windows(2)
        .any(|pair| pair[0] == 0xC2 && (0x80..0xA0).contains(&pair[1]))
        || text
            .bytes()
            .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
}

/// Whether a pyWhat match on `text` says something about it, rather than only that it
/// has the right characters and length.
fn is_trusted_match(entry: &RegexEntry, text: &str) -> bool {
    if entry.name == URL {
        let text = text.trim_start().to_ascii_lowercase();
        return text.contains("://") || text.starts_with("www.");
    }
    // `(?i)^(flag\{.*\}|...)$` takes junk with more braces inside, like
    // `THM{UyLgUqMJU}LjUkM^U}` from a chain of wrong decoders: a flag has one pair
    if entry.tags.iter().any(|tag| tag == "CTF Flag") {
        return matches_flag_pattern(text.trim());
    }
    match entry.name.as_str() {
        EC2_INSTANCE_ID => is_ec2_instance_id(text),
        ARN => is_arn(text),
        EMAIL => has_known_tld(text),
        IPV6 => is_ipv6_in_use(text),
        SQL_SERVER => names_a_sql_server(text),
        _ => true,
    }
}

/// pyWhat's name for EC2 instance IDs. Its pattern, `(?i)^i-[a-z0-9]{8}$` (or 17), takes
/// `I-NHyontTe`; real IDs are `i-` and 8 or 17 lower-case hex digits.
const EC2_INSTANCE_ID: &str = "Amazon Web Services EC2 Instance ID";

/// Whether `text` is an EC2 instance ID: see [`EC2_INSTANCE_ID`].
fn is_ec2_instance_id(text: &str) -> bool {
    text.trim().strip_prefix("i-").is_some_and(|id| {
        matches!(id.len(), 8 | 17) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// pyWhat's name for IPv6 addresses. Its pattern takes any groups of hex digits with colons
/// between them: character codes (`68:65:6c:6c:6f:20:6d:65` is `hello me`), and what a wrong
/// railfence key makes of them (`911:09:0114::2031:1510`).
const IPV6: &str = "Internet Protocol (IP) Address Version 6";

/// How the IPv6 addresses in use start: the blocks that IANA has given to the regional
/// registries, and the ones for documentation, link-local, private and multicast addresses.
const IPV6_PREFIXES: [&str; 18] = [
    "2001", "2002", "2003", "240", "241", "260", "261", "262", "263", "280", "2a0", "2a1", "2c0",
    "3fff", "fe80", "fc", "fd", "ff0",
];

/// Whether the address `text`, which may have brackets and a port, starts with one of
/// [`IPV6_PREFIXES`], or is the loopback address or an IPv4 address in IPv6's format.
pub(crate) fn is_ipv6_in_use(text: &str) -> bool {
    let text = text.trim().trim_start_matches('[').to_ascii_lowercase();
    let first_group = text.split(':').next().unwrap_or_default();
    (first_group.len() == 4 && IPV6_PREFIXES.iter().any(|p| first_group.starts_with(p)))
        || text == "::1"
        || text.starts_with("::1]")
        || text.starts_with("::ffff:")
}

/// pyWhat's name for SQL Server connection strings. Its pattern takes any three `key=value`
/// pairs with semicolons between them, so also a Caesar shift or ROT47 of a connection string.
const SQL_SERVER: &str = "SQL Server Connection String";

/// Whether the connection string `text` has a server: see [`SQL_SERVER`].
fn names_a_sql_server(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("server=") || text.contains("data source=")
}

/// pyWhat's name for ARNs. Its pattern is case-insensitive and allows anything between
/// the colons, so decoder junk such as `Arn:?n8A;m:p>oo:...` matches; real ARNs start
/// with `arn:`, a partition and a service in lower case (`arn:aws:sns:...`).
const ARN: &str = "Amazon Resource Name (ARN)";

/// Whether `text` starts like an ARN: see [`ARN`].
fn is_arn(text: &str) -> bool {
    let mut fields = text.trim().split(':');
    let lower_name = |field: Option<&str>| {
        field.is_some_and(|f| {
            f.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && f.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    };
    fields.next() == Some("arn") && lower_name(fields.next()) && lower_name(fields.next())
}

/// pyWhat's name for email addresses.
const EMAIL: &str = "Email Address";

/// Top-level domains an email address may end in: the common generic ones and the
/// country codes most used. pyWhat takes any, and a Caesar shift of an address is still
/// shaped like one (`uryyb@jbeyq.pbz` is ROT13 of `hello@world.com`), so a shifted address
/// was taken as plaintext and the search stopped at the ciphertext.
const EMAIL_TLDS: [&str; 112] = [
    "ac", "academy", "ae", "agency", "ai", "app", "ar", "art", "asia", "at", "au", "be", "bg",
    "biz", "blog", "br", "by", "ca", "cat", "cc", "ch", "cl", "cloud", "club", "cn", "co", "com",
    "company", "cz", "de", "design", "dev", "digital", "dk", "edu", "ee", "email", "es", "eu",
    "fi", "fm", "fr", "gg", "global", "gov", "gr", "group", "hk", "hr", "hu", "id", "ie", "il",
    "in", "info", "int", "io", "ir", "is", "it", "jobs", "jp", "kr", "life", "link", "live", "lt",
    "lu", "lv", "ly", "mail", "me", "media", "mil", "mobi", "museum", "mx", "my", "name", "net",
    "network", "news", "nl", "no", "nz", "online", "org", "page", "ph", "pk", "pl", "pro", "pt",
    "ro", "rs", "ru", "se", "sg", "sh", "site", "sk", "space", "store", "studio", "tech", "tv",
    "uk", "us", "website", "xyz", "za", "zone",
];

/// Whether the address `text` ends in one of [`EMAIL_TLDS`], or in an IP address in
/// brackets (`john.smith@[123.123.123.123]`).
fn has_known_tld(text: &str) -> bool {
    let text = text.trim();
    if text.ends_with(']') {
        return true;
    }
    let tld = text.rsplit('.').next().unwrap_or_default();
    EMAIL_TLDS
        .binary_search(&tld.to_ascii_lowercase().as_str())
        .is_ok()
}

/// Whether `text` is a phone number by lemmeknow 0.8's pattern: 10 to 13 digits, which may
/// be grouped with spaces, dots, dashes or parentheses, with an optional `+` and an
/// extension. The checker ignores phone numbers, which decoder junk is full of (see
/// [`EXCLUDED`]); the DTMF decoder uses this for keys pressed on a telephone keypad,
/// which do make a number. pywhat's own Phone Number pattern needs a `+`, parentheses or
/// separators, so it doesn't take the plain digits that a keypad gives.
pub(crate) fn is_phone_number(text: &str) -> bool {
    static PHONE_NUMBER: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"^(\s*(?:\+?(\d{1,3}))?[-. (]*(\d{3})[-. )]*(\d{3})[-. ]*(\d{4})(?: *x(\d+))?\s*)$",
        )
        .expect("the phone number pattern compiles")
    });
    !has_control_characters(text) && PHONE_NUMBER.is_match(text)
}

/// Shown for an internationalised domain name such as `bücher.example.com`.
const IDN: &str = "Internationalized Domain Name (IDN)";

/// What `text` is if it is a domain name or email address with a non-ASCII letter in it,
/// such as `hello.müller.example.com` or `müller@example.com`: what the Punycode decoder
/// turns `xn--` labels into. pyWhat's pattern for them is ASCII-only. Like an email address,
/// the domain has to end in one of [`EMAIL_TLDS`], which a Caesar shift of it doesn't.
/// ASCII domains without a scheme aren't URLs (see [`URL`]), so these need a non-ASCII
/// letter too.
fn identify_idn(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_ascii() {
        return None;
    }
    let (local, domain) = match text.split_once('@') {
        Some((local, domain)) => (Some(local), domain),
        None => (None, text),
    };
    if let Some(local) = local {
        let is_local_char = |c: char| c.is_alphanumeric() || "._%+-".contains(c);
        if local.is_empty() || local.len() > 64 || !local.chars().all(is_local_char) {
            return None;
        }
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let is_label = |label: &&str| {
        (1..=63).contains(&label.chars().count())
            && label.chars().all(|c| {
                c.is_ascii_alphanumeric() || c == '-' || (!c.is_ascii() && c.is_alphabetic())
            })
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let is_domain = labels.len() >= 2 && labels.iter().all(is_label) && has_known_tld(domain);
    is_domain.then(|| if local.is_some() { EMAIL } else { IDN }.to_string())
}

/// Formats the data result to a string
/// This is used to display the result in the UI
fn format_data_result(input: &RegexEntry) -> String {
    input.name.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkers::checker_type::{Check, Checker};
    use gibberish_or_not::Sensitivity;

    fn identify(text: &str) -> Option<String> {
        let result = Checker::<LemmeKnow>::new().check(text);
        result.is_identified.then_some(result.description)
    }

    #[test]
    fn test_url_exact_match() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(checker.check("https://google.com").is_identified);
    }

    #[test]
    fn test_url_with_extra_text_fails() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(
            !checker
                .check("https://google.com and some text")
                .is_identified
        );
    }

    #[test]
    fn test_ip_exact_match() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(checker.check("192.168.1.1").is_identified);
    }

    #[test]
    fn test_ip_with_extra_text_fails() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(!checker.check("IP is 192.168.1.1").is_identified);
    }

    #[test]
    fn whitespace_around_a_format_is_ignored() {
        for (text, name) in [
            ("192.168.0.1", "Internet Protocol (IP) Address Version 4"),
            ("bee@skerritt.blog", EMAIL),
            ("https://google.com", URL),
            ("i-1234567890abcdef0", EC2_INSTANCE_ID),
            ("arn:aws:iam::123456789012:user/bee", ARN),
            ("flag{this_is_the_flag}", CTF_FLAG),
        ] {
            for (before, after) in [
                ("", ""),
                ("", "\n"),
                ("", "\r\n"),
                ("\n", ""),
                (" ", " "),
                ("\t", "\t"),
                ("\r\n  ", " \n\n"),
            ] {
                let padded = format!("{before}{text}{after}");
                let result = Checker::<LemmeKnow>::new().check(&padded);
                assert!(result.is_identified, "{padded:?}");
                assert_eq!(result.description, name, "{padded:?}");
                // The text itself is reported as it was
                assert_eq!(result.text, padded);
            }
        }
        // Only around it, and it still has to be the whole text
        for text in ["192.168.\n0.1", "192.168.0.1\nis up", "\n", " \t\r\n"] {
            assert_eq!(identify(text), None, "{text:?}");
        }
        // The junk that is dropped by name or tag is dropped with a line break too
        for junk in ["736563726574\n", "BYFFIQILFX\n", "uryyb@jbeyq.pbz\n"] {
            assert_eq!(identify(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn test_s3_path() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(checker.check("s3://bucket/path/key").is_identified);
    }

    // Lemmeknow can only match if its an EXACT match
    // So this should fail
    #[test]
    fn test_bitcoin_with_extra_text_fails() {
        let checker = Checker::<LemmeKnow>::new().with_sensitivity(Sensitivity::Low);
        assert!(
            !checker
                .check("BTC address: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
                .is_identified
        );
    }

    #[test]
    fn charset_and_length_patterns_do_not_match() {
        // All from https://github.com/bee-san/Ciphey/issues/1031
        for junk in [
            "736563726574",                               // hex of "secret": "Phone Number"
            "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",   // SHA-1: "Bitly Secret Key"
            "63697068657920697320736f20636f6f6c212121",   // hex of "ciphey is so cool!!!"
            "BYFFIQILFX",                                 // Caesar shift: "ASIN"
            "38239407528649",                             // "Diners Club Card Number"
            "2544331120942583",                           // "MasterCard Number"
            "10000000146",                                // "Turkish Identification Number"
            "q8Zr1Xk0pLm3Vb7Nc5Tw9Hd2Fg4Js6Ky1Ue8Ri0Oa3", // "Bitcoin Cash Wallet Address"
            "6f2c9b0e8a7d4f1e3c5b9a8d7e6f5a4b3c2d1e0f",   // SHA-1 starting with 6: "ReCaptcha"
        ] {
            assert_eq!(identify(junk), None, "{junk}");
        }
    }

    #[test]
    fn pywhat_has_every_name_and_tag_used_here() {
        // A pattern that pyWhat renames would no longer be left out, or checked further
        for label in
            EXCLUDED
                .iter()
                .chain(&[URL, CTF_FLAG, EC2_INSTANCE_ID, ARN, EMAIL, IPV6, SQL_SERVER])
        {
            assert!(
                pywhat::regexes()
                    .iter()
                    .any(|entry| entry.name == *label || entry.tags.iter().any(|tag| tag == label)),
                "{label}"
            );
        }
    }

    #[test]
    fn encoded_text_is_not_a_format() {
        for encoded in [
            // 64 bytes in Base64: "Azure Cosmos DB Key"
            "MTAyMTIgMTAyMDIgMTEwMDAgMTEwMDAgMTEwMTAgMTAxMiAxMTEwMiAxMTAxMCAxMTAyMCAxMTAwMCAxMDIwMQ==",
            // `hello me` in hex and in decimal with colons, and `hi mom` in decimal after a
            // wrong railfence key: IPv6 addresses
            "68:65:6c:6c:6f:20:6d:65",
            "104:101:108:108:111:32:109:101",
            "911:09:0114::2031:1510",
            // ROT13 of a UUID: "Anypoint Platform Client ID"
            "550r8400-r29o-41q4-n716-446655440000",
            // ROT13 of a connection string
            "Freire=qo1;Qngnonfr=ybtva;Hfre Vq=orr",
        ] {
            assert_eq!(identify(encoded), None, "{encoded}");
        }
        assert_eq!(
            identify("550e8400-e29b-41d4-a716-446655440000").as_deref(),
            Some("UUID")
        );
        assert_eq!(
            identify("Server=db1;Database=login;User Id=bee").as_deref(),
            Some(SQL_SERVER)
        );
        for address in [
            "2001:db8::ff00:42:8329",
            "[2001:db8::1]:8080",
            "FE80::1ff:fe23:4567:890a",
            "::ffff:192.168.0.1",
            "::1",
        ] {
            assert_eq!(identify(address).as_deref(), Some(IPV6), "{address}");
        }
    }

    #[test]
    fn urls_need_a_scheme_or_www() {
        assert_eq!(identify("www.google.com").as_deref(), Some(URL));
        assert_eq!(identify("WWW.GOOGLE.COM").as_deref(), Some(URL));
        assert_eq!(
            identify("http://example.com/index.html?q=1").as_deref(),
            Some(URL)
        );
        // Shaped like a domain, but decoder junk
        assert_eq!(
            identify("L.bo?>HoPMPcPM0]tM1p?=-lsctbr_R^rIRSOM^kq=5c"),
            None
        );
        assert_eq!(identify("example.com"), None);
    }

    #[test]
    fn other_patterns_still_match() {
        assert!(identify("bee@skerritt.blog").is_some());
        assert!(identify("192.168.0.1").is_some());
        assert!(identify("arn:aws:sns:us-east-1:123456789012:my-topic").is_some());
        assert_eq!(
            identify("flag{this_is_the_flag}").as_deref(),
            Some(CTF_FLAG),
            "pyWhat's own flag pattern"
        );
    }

    #[test]
    fn caesar_shifted_and_atbashed_flags_are_not_flags() {
        // Shifts and Atbash keep a flag's shape. Accepting these stopped the search at the
        // ciphertext instead of letting Caesar or Atbash find the flag.
        for encoded in [
            "synt{guvf_vf_gur_synt}",  // ROT13 of flag{this_is_the_flag}
            "cvpbPGS{o4f3_64_1f_sha}", // ROT13 of picoCTF{...}
            "UGO{f0z3_sy4t_u3e3}",     // ROT13 of HTB{...}
            "GSN{gibs4xpn3_i0xph}",    // ROT13 of THM{...}
            "krxlXGU{y4h3_64_1h_ufm}", // Atbash of picoCTF{...}
            "uozt{gsrh_rh_gsv_uozt}",  // Atbash of flag{...}
            "galf{sedt_dt_seh_galf}",  // a Caesar shift of that Atbash
        ] {
            assert_eq!(identify(encoded), None, "{encoded}");
        }
        // Prefixes without a flag word are kept unless they are an encoded one
        assert_eq!(identify("SEKAI{y0u_f0und_m3}").as_deref(), Some(CTF_FLAG));
        assert_eq!(identify("dice{sp4rkl3s}").as_deref(), Some(CTF_FLAG));
        assert_eq!(identify("ENO{w3ll_d0ne!}").as_deref(), Some(CTF_FLAG));
        // ...as long as the contents look like a flag's. These are ROT47 junk from the
        // search.
        for junk in [
            "zw{~|~vw|}",
            "U9SB{4@<5eN}",
            "Om{HUkOiVJPgvtmo4]^j4onpX\\k95}",
        ] {
            assert_eq!(identify(junk), None, "{junk}");
        }
        // A flag word makes any contents fine
        assert_eq!(identify("flag{~|~}").as_deref(), Some(CTF_FLAG));
    }

    #[test]
    fn shape_only_matches_need_the_real_format() {
        // Match pyWhat's or lemmeknow's patterns, but are decoder junk or Caesar shifts
        for junk in [
            "I-NHyontTe",                                                       // EC2 ID
            "Arn:?n8A;m:p>oo:o;n?8:<9pr<9<=nm8o899@:<:=>>:;=@@8?<or?@9nm:A9?9", // ARN
            "uryyb@jbeyq.pbz",                    // ROT13 of hello@world.com
            "lyl.cwsdr@mywzkxi.ybq",              // a Caesar shift of an email address
            "ACq8Zr1Xk0pLm3Vb7Nc5Tw9Hd2Fg4Js6Ky", // "Twilio Account SID": AC and 32 characters
        ] {
            assert_eq!(identify(junk), None, "{junk}");
        }
        let facebook = format!("EA{}", "AbCd12".repeat(40));
        assert_eq!(
            identify(&facebook),
            None,
            "two letters and 190 letters or digits"
        );
        for (text, name) in [
            ("i-1234567890abcdef0", EC2_INSTANCE_ID),
            ("arn:aws:iam::123456789012:user/bee", ARN),
            ("hello@world.com", EMAIL),
            ("first.last@university.ac.uk", EMAIL),
            ("john.smith@[123.123.123.123]", EMAIL),
        ] {
            assert_eq!(identify(text).as_deref(), Some(name), "{text}");
        }
    }

    #[test]
    fn text_with_control_characters_is_not_a_format() {
        assert_eq!(identify("192.168.0.1\u{1}"), None);
        assert_eq!(identify("flag{a\u{7f}b}"), None);
        assert!(identify("flag{tabs\tare fine}").is_some());
    }

    #[test]
    fn email_tlds_are_sorted() {
        assert!(EMAIL_TLDS.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn flags_without_a_flag_word_need_words_inside() {
        for flag in [
            "SEKAI{y0u_f0und_m3}",
            "dice{sp4rkl3s}",
            "ENO{w3ll_d0ne!}",
            "DEADFACE{d34d_f4c3}",
            "hxp{j4p4n3s3_fl4g}",
        ] {
            assert_eq!(identify(flag).as_deref(), Some(CTF_FLAG), "{flag}");
        }
        for junk in [
            "QCIYG{u3ja0kc_r0_q3i41}", // a Caesar shift of SEKAI{y0u_f0und_m3}
            "NZFVD{t0p_a0piy_h3}",     // another, with two words by chance
            "wyv{wxwwwyvvyzyvxvy}",    // wrong ROT47 and railfence keys on digits
            "spovwuot{my}",
            "SEKAI{7e1b9e3a}", // too little hex to tell it from a shift of it
        ] {
            assert_eq!(identify(junk), None, "{junk}");
        }
        // A flag word makes any contents fine
        assert_eq!(identify("flag{7e1b9e3a}").as_deref(), Some(CTF_FLAG));
        assert!(identify("SECCON{7e1b9e3a}").is_some());
    }

    #[test]
    fn flags_with_a_long_hex_number_need_no_flag_word() {
        for flag in [
            "CLV{43b4acdcbb71c75d1b69fbb80279732b}", // asked on Discord
            "CLV{43B4ACDCBB71C75D1B69FBB80279732B}",
            "SEKAI{9cad68386d070c41}",
            "dam{3f2b8c1e-5d4a-4e6f-9b7c-0a1d2e3f4b5c}",
            "SEKAI{da39a3ee5e6b4b0d3255bfef95601890afd80709}\n",
        ] {
            assert_eq!(identify(flag).as_deref(), Some(CTF_FLAG), "{flag}");
        }
        for not_a_flag in [
            "PYI{43o4npqpoo71p75q1o69soo80279732o}", // ROT13 of the first one
            "XOE{43y4zxwxyy71x75w1y69uyy80279732y}", // Atbash of it
            "CLV{43b4AcdcBB71c75d1b69fbb80279732b}", // both cases
            "SEKAI{9cad68386d070c4}",                // 15 digits
            "SEKAI{1234567890123456}",               // no letters
            "SEKAI{abcdefabcdefabcdef}",             // only letters
            "SEKAI{123456789012345abc}",             // three letters
            "SEKAI{----------------}",
            "synt{43b4acdcbb71c75d1b69fbb80279732b}", // the prefix is ROT13 of `flag`
            "{43b4acdcbb71c75d1b69fbb80279732b}",
            "CLV{43b4acdcbb71c75d1b69fbb80279732b",
        ] {
            assert_eq!(identify(not_a_flag), None, "{not_a_flag}");
        }
    }

    #[test]
    fn a_flag_prefix_may_have_punctuation() {
        for flag in [
            "AXO-{CIPHER_TITAN}", // asked on Discord
            "SEKAI-{y0u_f0und_m3}",
            "my-first.ctf:{h3ll0_w0rld}",
            "SEKAI-{9cad68386d070c41}",
            // A flag word makes any contents fine
            "FLAG-{7e1b9e3a}",
            "flag:{~|~}",
            // Without one the contents decide
            "picoCTF-2024{hello_world}",
        ] {
            assert_eq!(identify(flag).as_deref(), Some(CTF_FLAG), "{flag}");
        }
        for not_a_flag in [
            "NKB-{PVCURE_GVGNA}", // ROT13 of the first one
            "ZCL-{XRKSVI_GRGZM}", // Atbash of it
            "synt-{7e1b9e3a}",    // ROT13 of `flag-{...}`
            "SEKAI-{7e1b9e3a}",
            "thm-{4SMaPrea1rgI}", // Affine made it of `muv-{4RVdGwjd1wzP}`
            "xhJnaMlJqqCj-cTf{gz30k3P3q7UkwCmQDcMb}", // a transposition of random letters
            "-{hello_world}",
            "-axo{hello_world}",
            "a,b{hello_world}",
            "AXO -{hello_world}",
            "AXO-{hello_world",
        ] {
            assert_eq!(identify(not_a_flag), None, "{not_a_flag}");
        }
        assert!(is_marked_ctf_flag("Flag-{x}"));
        assert!(!is_marked_ctf_flag("HTB-{x}"));
        assert!(!is_marked_ctf_flag("my-ctf{x}"));
        assert!(!is_marked_ctf_flag("AXO-{x}"));
        // The ciphers that keep the shape leave these to the checkers
        assert!(!is_unmarked_ctf_flag("AXO-{x}"));
        assert!(!is_unmarked_ctf_flag("note:{come at once}"));
        // but not a hash, which a small shift can leave one
        assert!(is_unmarked_ctf_flag("SEKAI-{9cad68386d070c41}"));
        assert!(is_unmarked_hex_flag("SEKAI-{9cad68386d070c41}"));
    }

    #[test]
    fn marked_and_unmarked_flags() {
        assert!(is_marked_ctf_flag("SECCON{x}"));
        assert!(is_marked_ctf_flag("picoCTF{b4s3_64_1s_fun}"));
        assert!(is_marked_ctf_flag("flag{x}"));
        assert!(!is_marked_ctf_flag("SEKAI{x}"));
        assert!(!is_marked_ctf_flag("synt{x}"));
        assert!(is_unmarked_ctf_flag("SEKAI{x}"));
        assert!(is_unmarked_ctf_flag("pCb_1uioT{436_sfncFs4_}"));
        assert!(!is_unmarked_ctf_flag("DUCTF{x}"));
        assert!(!is_unmarked_ctf_flag("hello"));
        // A flag word by chance inside a prefix doesn't count
        assert!(is_unmarked_ctf_flag("ohTBJ00m3_ddRN{_wv}"));
        assert!(is_unmarked_hex_flag(
            "CLV{43b4acdcbb71c75d1b69fbb80279732b}\n"
        ));
        assert!(!is_unmarked_hex_flag(
            "flag{43b4acdcbb71c75d1b69fbb80279732b}"
        ));
        assert!(!is_unmarked_hex_flag("SEKAI{y0u_f0und_m3}"));
        assert!(!is_unmarked_hex_flag("43b4acdcbb71c75d1b69fbb80279732b"));
        assert!(is_marked_ctf_flag("ctf2024{x}"));
        assert!(is_marked_ctf_flag("TryHackMe{x}"));
    }

    #[test]
    fn flag_pattern_matches_the_regex() {
        let regex =
            regex::Regex::new(r"^[A-Za-z][A-Za-z0-9_.:-]{1,19}\{[^{}\n]{1,200}\}$").unwrap();
        let mut texts: Vec<String> = [
            "flag{x}",
            "a{b}",
            "ab{}",
            "ab{c}",
            "1b{c}",
            "a-{c}",
            "a:{c}",
            "a.b{c}",
            "a+{c}",
            "-a{c}",
            "ab{c}d",
            "ab{c{d}",
            "ab{c}}",
            "ab{\n}",
            "ab{é}",
            "é{a}",
            "abcdefghijklmnopqrst{x}",
            "abcdefghijklmnopqrstu{x}",
            "{x}",
            "ab",
            "",
            "ab{{}",
            "a_{x}",
            "a__{ü😂}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        texts.push(format!("ab{{{}}}", "x".repeat(200)));
        texts.push(format!("ab{{{}}}", "x".repeat(201)));
        texts.push(format!("ab{{{}}}", "é".repeat(200)));
        let alphabet: Vec<char> = "aZ09_{}-.:+\n é".chars().collect();
        let mut seed: u64 = 0x1031;
        for len in 0..40 {
            for _ in 0..50 {
                texts.push(
                    (0..len)
                        .map(|_| {
                            seed ^= seed << 13;
                            seed ^= seed >> 7;
                            seed ^= seed << 17;
                            alphabet[(seed % alphabet.len() as u64) as usize]
                        })
                        .collect(),
                );
            }
        }
        for text in &texts {
            assert_eq!(matches_flag_pattern(text), regex.is_match(text), "{text:?}");
        }
    }

    #[test]
    fn flags_in_any_ctf_format() {
        // pyWhat has names for the formats of some CTFs
        for (flag, name) in [
            ("picoCTF{b4s3_64_1s_fun}", "picoCTF Flag Format"),
            ("DUCTF{d0wn_und3r}", "DownUnderCTF Flag Format"),
            ("csawctf{n0t_s0_h4rd}", CTF_FLAG),
            ("uiuctf{rust_is_great}", "UIUCTF Flag Format"),
            ("csawctf{the_answer_is_42}\n", CTF_FLAG),
        ] {
            assert_eq!(identify(flag).as_deref(), Some(name), "{flag:?}");
        }
        for not_a_flag in [
            "{\"key\": \"value\"}",
            "a{b}",
            "int main() { return 0; }",
            "x{a{b}}",
        ] {
            assert_eq!(identify(not_a_flag), None, "{not_a_flag:?}");
        }
    }

    #[test]
    fn internationalised_domains_and_addresses_are_identified() {
        // What the Punycode decoder makes of `xn--` labels
        for (text, name) in [
            ("bücher.example.com", IDN),
            ("hello.müller.example.com", IDN),
            ("müller@example.com", EMAIL),
            ("пример.рф.com", IDN),
        ] {
            assert_eq!(identify(text).as_deref(), Some(name), "{text}");
        }
        for junk in [
            // An unknown top-level domain, as a Caesar shift gives
            "oüpure.rknzcyr.pbz",
            // Not a domain
            "loginsbücherse)amplescom",
            "bücher",
            "bücher..com",
            "-bücher.com",
        ] {
            assert_eq!(identify(junk), None, "{junk}");
        }
        // ASCII domains without a scheme still aren't URLs
        assert_eq!(identify("example.com"), None);
    }

    #[test]
    fn lemmeknow_flag_formats_need_one_pair_of_braces() {
        // `(?i)^(thm\{.*\})$` takes this chain of wrong decodings
        assert_eq!(identify("THM{UyLgUqMJU}LjUkM^U}"), None);
        assert!(identify("THM{h4ck_th3_pl4n3t}").is_some());
        assert!(identify("flag{a_b}").is_some());
    }

    #[test]
    fn jwts_are_left_to_the_jwt_decoder() {
        // pywhat knows JWTs, which lemmeknow 0.8 couldn't compile; the checker doesn't
        // take one as plaintext, so the JWT decoder decodes its payload
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assert_eq!(identify(token), None);
    }

    #[test]
    fn phone_numbers_are_recognised_but_not_identified() {
        assert!(is_phone_number("18005551234"));
        assert!(!is_phone_number("hello"));
        assert_eq!(identify("18005551234"), None);
    }

    /// Texts pyWhat identifies, across rarities and tags, including the slowest
    /// patterns to compile (Discord Webhook, URL, YouTube Video).
    const IDENTIFIABLE: [&str; 11] = [
        "https://google.com",
        "192.168.1.1",
        "bee@skerritt.blog",
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_abcd",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "UC11L3JDgDQMyH8iolKkVZ4w",
        "4111111111111111",
        "s3://bucket/path/key",
        "8888888888",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        "arn:aws:iam::123456789012:user/bee",
    ];

    /// The texts in [`IDENTIFIABLE`] that pyWhat matches only by their characters and
    /// length (a card number and a phone number), which the checker drops.
    const CHARSET_ONLY: [&str; 2] = ["4111111111111111", "8888888888"];

    #[test]
    fn known_formats_are_identified() {
        let checker = Checker::<LemmeKnow>::new();
        for text in IDENTIFIABLE {
            assert_eq!(
                checker.check(text).is_identified,
                !CHARSET_ONLY.contains(&text),
                "{text:?}"
            );
        }
        assert!(!checker.check("hello my name is bee").is_identified);
    }
}
