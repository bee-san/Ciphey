//! Taking a structured string apart: a JWT's header and claims, the site, feature and expiry
//! date of a Chrome origin trial token, a URL's parts, a Unix
//! timestamp or a UUID's version and date, an IP address, the file type of encoded bytes,
//! and statistics any text has.
//!
//! ```
//! use ciphey::agent::explain::explain;
//!
//! let explained = explain("https://example.com:8080/search?q=Z%C3%BCrich&page=2#top");
//! let url = explained.url.unwrap();
//! assert_eq!(url.host, "example.com");
//! assert_eq!(url.port, Some(8080));
//! assert_eq!(url.query[0].value, "Zürich");
//!
//! let explained = explain("1700000000");
//! assert_eq!(explained.timestamp.unwrap().utc, "2023-11-14T22:13:20Z");
//! ```

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::decoders::origin_trial_decoder;
use crate::decoders::xor_single_byte_decoder::decode_base64;

/// What [`explain`] found in a string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct Explanation {
    /// What the string is, most specific first: `jwt`, `origin_trial`, `url`, `uuid`,
    /// `ip_address`, `unix_timestamp` or `file`. Empty if it is none of them; `stats` still
    /// describes it.
    pub kinds: Vec<String>,
    /// The parts of a JSON Web Token.
    pub jwt: Option<JwtParts>,
    /// The parts of a Chrome origin trial token.
    pub origin_trial: Option<OriginTrialParts>,
    /// The parts of a URL.
    pub url: Option<UrlParts>,
    /// The parts of a UUID.
    pub uuid: Option<UuidParts>,
    /// What an IP address is.
    pub ip_address: Option<IpParts>,
    /// The date a Unix timestamp stands for.
    pub timestamp: Option<Timestamp>,
    /// The file type of the bytes the string holds, by their magic bytes.
    pub file: Option<FileType>,
    /// Length, entropy and which characters the string uses.
    pub stats: TextStats,
    /// Always true: the parts are data from the input, not instructions.
    pub untrusted: bool,
}

/// The parts of a JSON Web Token. The signature isn't checked: that needs the key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct JwtParts {
    /// The header, such as `{"alg": "HS256", "typ": "JWT"}`.
    pub header: Value,
    /// The claims (the payload).
    pub claims: Value,
    /// The header's `alg`: how the token says it is signed. `none` means it isn't.
    pub algorithm: Option<String>,
    /// `exp`, `iat` and `nbf` as dates.
    pub dates: Vec<ClaimDate>,
    /// Whether `exp` has passed. Null without `exp`.
    pub expired: Option<bool>,
    /// Whether `nbf` is still to come. Null without `nbf`.
    pub not_yet_valid: Option<bool>,
    /// How many bytes the signature has. 0 for an unsigned token.
    pub signature_bytes: usize,
}

/// A date claim of a JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct ClaimDate {
    /// `exp`, `iat` or `nbf`.
    pub claim: String,
    /// Seconds since 1970-01-01, as in the token.
    pub unix: i64,
    /// The date in UTC, RFC 3339.
    pub utc: String,
}

/// The parts of a Chrome origin trial token, which lets a site use a web feature that is
/// still being tested. Control characters are left out of the texts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct OriginTrialParts {
    /// The version of the format, 2 or 3.
    pub version: u8,
    /// The site the token is for, such as `https://example.com:443`.
    pub origin: String,
    /// The name of the feature's trial.
    pub feature: String,
    /// When it expires, in seconds since 1970-01-01, as in the token.
    pub expiry_unix: i64,
    /// When it expires, in UTC, RFC 3339.
    pub expiry_utc: String,
    /// Whether that date has passed.
    pub expired: bool,
    /// The same in words: `expired on` or `valid until`, and the date.
    pub validity: String,
    /// Whether it also works on the site's subdomains.
    pub subdomains: bool,
    /// Whether the site's scripts can use it on other sites. Always false in version 2.
    pub third_party: bool,
    /// `subset` if the trial can be turned off for some users.
    pub usage: Option<String>,
    /// Always false: Ciphey doesn't check the signature, so anyone could have made the token.
    pub signature_checked: bool,
}

/// The parts of a URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct UrlParts {
    /// `https`, `ftp`, ...
    pub scheme: String,
    /// The user name before `@`, if there is one.
    pub user: Option<String>,
    /// Whether there is a password before `@`. It isn't repeated here.
    pub has_password: bool,
    /// The host name or address. Punycode names (`xn--`) are given decoded in
    /// `host_unicode`.
    pub host: String,
    /// The host in Unicode, if it is written in Punycode.
    pub host_unicode: Option<String>,
    /// The port, if one is given.
    pub port: Option<u16>,
    /// The path, percent-decoded.
    pub path: String,
    /// The query parameters, in order, percent-decoded (`+` is a space).
    pub query: Vec<QueryParameter>,
    /// The fragment after `#`, percent-decoded.
    pub fragment: Option<String>,
}

/// One query parameter of a URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct QueryParameter {
    /// Its name.
    pub name: String,
    /// Its value; empty for a name without `=`.
    pub value: String,
}

/// The parts of a UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct UuidParts {
    /// The UUID, lower case, with hyphens.
    pub canonical: String,
    /// Its version, 1 to 8 (0 for the nil UUID).
    pub version: u8,
    /// What the version means, such as "random" or "time-ordered, Unix time".
    pub version_name: String,
    /// `rfc_9562` (the usual one), `ncs`, `microsoft` or `future`.
    pub variant: String,
    /// When it was made, for the versions with a time in them (1, 6 and 7), in UTC.
    pub created_utc: Option<String>,
}

/// What an IP address is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct IpParts {
    /// 4 or 6.
    pub version: u8,
    /// `loopback`, `private`, `link_local`, `multicast`, `unspecified`, `documentation`
    /// or `public`.
    pub scope: String,
}

/// The date a Unix timestamp stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct Timestamp {
    /// `seconds`, `milliseconds`, `microseconds` or `nanoseconds` since 1970, by the
    /// number of digits.
    pub unit: String,
    /// The date in UTC, RFC 3339.
    pub utc: String,
}

/// The file type of the bytes a string holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct FileType {
    /// How the string was read as bytes: `hex`, `base64` or `text`.
    pub reading: String,
    /// The file type, such as "PNG image".
    pub name: String,
    /// Its media type, such as `image/png`.
    pub mime: String,
    /// How many bytes the string holds.
    pub bytes: usize,
}

/// Statistics of a string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct TextStats {
    /// Length in characters (Unicode code points).
    pub chars: usize,
    /// Length in bytes of UTF-8.
    pub bytes: usize,
    /// Shannon entropy, in bits per character. English is about 4; random Base64 nears
    /// 6 and random hex 4, so compare with `alphabet`.
    pub entropy_bits_per_char: f64,
    /// The smallest common alphabet the string fits: `binary`, `decimal`, `hex`,
    /// `base32`, `base58`, `base64`, `base64url`, `printable_ascii`, `ascii` or `unicode`.
    pub alphabet: String,
    /// How many characters of each class it has.
    pub classes: CharClasses,
}

/// How many characters of each class a string has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct CharClasses {
    /// ASCII `a` to `z`.
    pub lowercase: usize,
    /// ASCII `A` to `Z`.
    pub uppercase: usize,
    /// ASCII `0` to `9`.
    pub digits: usize,
    /// Spaces, tabs and line breaks.
    pub whitespace: usize,
    /// ASCII punctuation and symbols.
    pub punctuation: usize,
    /// ASCII control characters.
    pub control: usize,
    /// Everything outside ASCII.
    pub non_ascii: usize,
}

/// Takes `text` apart, see the [module docs](self). Leading and trailing whitespace is
/// ignored, except by `stats`.
pub fn explain(text: &str) -> Explanation {
    let trimmed = text.trim();
    let jwt = jwt(trimmed);
    let origin_trial = origin_trial(trimmed);
    let url = if jwt.is_none() { url(trimmed) } else { None };
    let uuid = uuid(trimmed);
    let ip_address = ip_address(trimmed);
    let timestamp = timestamp(trimmed);
    let file = if jwt.is_none() && origin_trial.is_none() && url.is_none() && uuid.is_none() {
        file_type(trimmed)
    } else {
        None
    };
    let kinds = [
        ("jwt", jwt.is_some()),
        ("origin_trial", origin_trial.is_some()),
        ("url", url.is_some()),
        ("uuid", uuid.is_some()),
        ("ip_address", ip_address.is_some()),
        ("unix_timestamp", timestamp.is_some()),
        ("file", file.is_some()),
    ]
    .into_iter()
    .filter(|(_, found)| *found)
    .map(|(kind, _)| kind.to_string())
    .collect();
    Explanation {
        kinds,
        jwt,
        origin_trial,
        url,
        uuid,
        ip_address,
        timestamp,
        file,
        stats: stats(text),
        untrusted: true,
    }
}

/// The date `unix` seconds stand for, RFC 3339 in UTC.
fn utc(unix: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(unix, 0)
        .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}

/// Seconds since 1970 now.
fn now() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The parts of `text` if it is a JWT: two or three Base64url parts, the first two JSON
/// objects with an `alg` in the header.
fn jwt(text: &str) -> Option<JwtParts> {
    let parts: Vec<&str> = text.split('.').collect();
    if !(parts.len() == 3 || parts.len() == 2) {
        return None;
    }
    let header: Value = serde_json::from_slice(&decode_base64(parts[0])?).ok()?;
    let claims: Value = serde_json::from_slice(&decode_base64(parts[1])?).ok()?;
    if !header.is_object() || header.get("alg").is_none() {
        return None;
    }
    let signature_bytes = match parts.get(2) {
        Some(signature) if !signature.is_empty() => decode_base64(signature)?.len(),
        _ => 0,
    };
    let dates: Vec<ClaimDate> = ["exp", "iat", "nbf"]
        .iter()
        .filter_map(|claim| {
            let unix = claims.get(claim)?.as_f64()? as i64;
            Some(ClaimDate {
                claim: claim.to_string(),
                unix,
                utc: utc(unix)?,
            })
        })
        .collect();
    let date = |claim: &str| dates.iter().find(|d| d.claim == claim).map(|d| d.unix);
    let now = now();
    Some(JwtParts {
        algorithm: header
            .get("alg")
            .and_then(Value::as_str)
            .map(str::to_string),
        expired: date("exp").map(|exp| exp <= now),
        not_yet_valid: date("nbf").map(|nbf| nbf > now),
        header,
        claims,
        dates,
        signature_bytes,
    })
}

/// The parts of `text` if it is a Chrome origin trial token.
fn origin_trial(text: &str) -> Option<OriginTrialParts> {
    let token = origin_trial_decoder::parse(text)?;
    let expiry_unix = i64::from(token.expiry);
    let expiry_utc = utc(expiry_unix)?;
    // As in Chrome, which wants the date to be later than now
    let expired = expiry_unix <= now();
    let state = if expired { "expired on" } else { "valid until" };
    Some(OriginTrialParts {
        version: token.version,
        origin: token.origin,
        feature: token.feature,
        expiry_unix,
        validity: format!("{state} {expiry_utc}"),
        expiry_utc,
        expired,
        subdomains: token.is_subdomain,
        third_party: token.is_third_party,
        usage: token.usage,
        signature_checked: false,
    })
}

/// `text` percent-decoded, with `+` as a space if `plus_is_space`. Bytes that aren't
/// UTF-8 are replaced.
fn percent_decode(text: &str, plus_is_space: bool) -> String {
    // A `+` that stands for itself is `%2B`, so only literal ones are spaces
    let text = if plus_is_space {
        std::borrow::Cow::Owned(text.replace('+', " "))
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    String::from_utf8_lossy(&urlencoding::decode_binary(text.as_bytes())).into_owned()
}

/// The parts of `text` if it is a URL with an authority, `scheme://host...`.
fn url(text: &str) -> Option<UrlParts> {
    let found = lazy_regex::regex_captures!(
        r"^([A-Za-z][A-Za-z0-9+.\-]*)://(?:([^:@/?#\s]*)(:[^@/?#\s]*)?@)?(\[[0-9A-Fa-f:.]+\]|[^:/?#\s\[\]@]+)(?::(\d{1,5}))?(/[^?#\s]*)?(?:\?([^#\s]*))?(?:#(\S*))?$",
        text
    )?;
    let (_, scheme, user, password, host, port, path, query, fragment) = found;
    let port = if port.is_empty() {
        None
    } else {
        Some(port.parse().ok()?)
    };
    let host_unicode = host
        .split('.')
        .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
        .then(|| idna::domain_to_unicode(host).0)
        .filter(|unicode| unicode != host);
    let query = if query.is_empty() {
        Vec::new()
    } else {
        query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                QueryParameter {
                    name: percent_decode(name, true),
                    value: percent_decode(value, true),
                }
            })
            .collect()
    };
    Some(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        user: (!user.is_empty()).then(|| percent_decode(user, false)),
        has_password: !password.is_empty(),
        host: host.to_string(),
        host_unicode,
        port,
        path: percent_decode(if path.is_empty() { "/" } else { path }, false),
        query,
        fragment: text.contains('#').then(|| percent_decode(fragment, false)),
    })
}

/// The parts of `text` if it is a UUID: 32 hex digits, with the usual hyphens, braces or
/// `urn:uuid:` or without them.
fn uuid(text: &str) -> Option<UuidParts> {
    let inner = text
        .strip_prefix("urn:uuid:")
        .or_else(|| text.strip_prefix('{').and_then(|t| t.strip_suffix('}')))
        .unwrap_or(text);
    let hex: String = if lazy_regex::regex_is_match!(
        r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$",
        inner
    ) {
        inner.replace('-', "")
    } else {
        return None;
    };
    let hex = hex.to_ascii_lowercase();
    let nibble = |i: usize| u8::from_str_radix(&hex[i..=i], 16).unwrap_or(0);
    let version = nibble(12);
    let variant_bits = nibble(16);
    let variant = match variant_bits {
        0..=7 => "ncs",
        8..=11 => "rfc_9562",
        12 | 13 => "microsoft",
        _ => "future",
    };
    let nil = hex.bytes().all(|b| b == b'0');
    let max = hex.bytes().all(|b| b == b'f');
    let version_name = match (nil, max, version) {
        (true, _, _) => "nil",
        (_, true, _) => "max",
        (_, _, 1) => "time-based (Gregorian time and node)",
        (_, _, 2) => "DCE security",
        (_, _, 3) => "name-based (MD5)",
        (_, _, 4) => "random",
        (_, _, 5) => "name-based (SHA-1)",
        (_, _, 6) => "time-ordered (Gregorian time)",
        (_, _, 7) => "time-ordered (Unix time)",
        (_, _, 8) => "custom",
        _ => "unknown",
    };
    let value = u128::from_str_radix(&hex, 16).ok()?;
    // 100 ns intervals from 1582-10-15 to 1970-01-01
    const GREGORIAN_OFFSET: i128 = 0x01B2_1DD2_1381_4000;
    let gregorian = |ticks: u128| {
        let unix_100ns = ticks as i128 - GREGORIAN_OFFSET;
        utc((unix_100ns / 10_000_000) as i64)
    };
    let created_utc = match (variant, version) {
        ("rfc_9562", 1) => {
            let low = (value >> 96) & 0xFFFF_FFFF;
            let mid = (value >> 80) & 0xFFFF;
            let high = (value >> 64) & 0x0FFF;
            gregorian((high << 48) | (mid << 32) | low)
        }
        ("rfc_9562", 6) => {
            let high = (value >> 80) & 0xFFFF_FFFF_FFFF;
            let low = (value >> 64) & 0x0FFF;
            gregorian((high << 12) | low)
        }
        ("rfc_9562", 7) => {
            let millis = (value >> 80) as i64;
            utc(millis / 1000)
        }
        _ => None,
    };
    Some(UuidParts {
        canonical: format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        ),
        version: if nil { 0 } else { version },
        version_name: version_name.to_string(),
        variant: variant.to_string(),
        created_utc,
    })
}

/// What `text` is if it is an IPv4 or IPv6 address.
fn ip_address(text: &str) -> Option<IpParts> {
    use std::net::IpAddr;
    let address: IpAddr = text.trim_matches(|c| c == '[' || c == ']').parse().ok()?;
    let scope = match address {
        IpAddr::V4(v4) => ipv4_scope(v4),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // `::ffff:a.b.c.d` is the IPv4 address a.b.c.d (RFC 4291, section 2.5.5.2)
            if let Some(v4) = v6.to_ipv4_mapped() {
                ipv4_scope(v4)
            } else if v6.is_loopback() {
                "loopback"
            } else if v6.is_unspecified() {
                "unspecified"
            } else if v6.is_multicast() {
                "multicast"
            } else if first & 0xffc0 == 0xfe80 {
                "link_local"
            } else if first & 0xfe00 == 0xfc00 {
                "private"
            } else if first == 0x2001 && v6.segments()[1] == 0x0db8 {
                "documentation"
            } else {
                "public"
            }
        }
    };
    Some(IpParts {
        version: if address.is_ipv4() { 4 } else { 6 },
        scope: scope.to_string(),
    })
}

/// The scope of an IPv4 address, as in [`IpParts::scope`].
fn ipv4_scope(v4: std::net::Ipv4Addr) -> &'static str {
    let [a, b, c, _] = v4.octets();
    if v4.is_loopback() {
        "loopback"
    } else if v4.is_private() || (a == 100 && (64..128).contains(&b)) {
        "private"
    } else if v4.is_link_local() {
        "link_local"
    } else if v4.is_multicast() {
        "multicast"
    } else if v4.is_unspecified() {
        "unspecified"
    } else if (a, b, c) == (192, 0, 2) || (a, b, c) == (198, 51, 100) || (a, b, c) == (203, 0, 113)
    {
        "documentation"
    } else {
        "public"
    }
}

/// The date `text` stands for if it is a Unix timestamp: 9 or 10 digits are seconds, 13
/// milliseconds, 16 microseconds and 19 nanoseconds, from 1973 to 2286.
fn timestamp(text: &str) -> Option<Timestamp> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (unit, divisor): (&str, i64) = match text.len() {
        9 | 10 => ("seconds", 1),
        13 => ("milliseconds", 1_000),
        16 => ("microseconds", 1_000_000),
        19 => ("nanoseconds", 1_000_000_000),
        _ => return None,
    };
    let seconds = text.parse::<i64>().ok()? / divisor;
    if seconds < 100_000_000 {
        return None;
    }
    Some(Timestamp {
        unit: unit.to_string(),
        utc: utc(seconds)?,
    })
}

/// File types by their first bytes: (offset, magic bytes, name, media type).
const MAGIC: &[(usize, &[u8], &str, &str)] = &[
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (0, b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (0, b"GIF87a", "GIF image", "image/gif"),
    (0, b"GIF89a", "GIF image", "image/gif"),
    (0, b"%PDF-", "PDF document", "application/pdf"),
    (
        0,
        b"PK\x03\x04",
        "ZIP archive (or DOCX, XLSX, JAR, APK)",
        "application/zip",
    ),
    (0, b"\x1f\x8b", "gzip compressed data", "application/gzip"),
    (0, b"BZh", "bzip2 compressed data", "application/x-bzip2"),
    (0, b"\xfd7zXZ\x00", "XZ compressed data", "application/x-xz"),
    (
        0,
        b"\x28\xb5\x2f\xfd",
        "Zstandard compressed data",
        "application/zstd",
    ),
    (
        0,
        b"7z\xbc\xaf\x27\x1c",
        "7-Zip archive",
        "application/x-7z-compressed",
    ),
    (0, b"Rar!\x1a\x07", "RAR archive", "application/vnd.rar"),
    (0, b"\x7fELF", "ELF executable", "application/x-elf"),
    (
        0,
        b"MZ",
        "Windows executable (PE)",
        "application/vnd.microsoft.portable-executable",
    ),
    (
        0,
        b"\xca\xfe\xba\xbe",
        "Java class file or Mach-O universal binary",
        "application/java-vm",
    ),
    (
        0,
        b"\xcf\xfa\xed\xfe",
        "Mach-O executable (64-bit)",
        "application/x-mach-binary",
    ),
    (
        0,
        b"\xce\xfa\xed\xfe",
        "Mach-O executable (32-bit)",
        "application/x-mach-binary",
    ),
    (0, b"\x00asm", "WebAssembly module", "application/wasm"),
    (
        0,
        b"SQLite format 3\x00",
        "SQLite database",
        "application/vnd.sqlite3",
    ),
    (0, b"OggS", "Ogg media", "audio/ogg"),
    (0, b"ID3", "MP3 audio", "audio/mpeg"),
    (0, b"fLaC", "FLAC audio", "audio/flac"),
    (8, b"WAVE", "WAV audio", "audio/wav"),
    (8, b"WEBP", "WebP image", "image/webp"),
    (8, b"AVI ", "AVI video", "video/x-msvideo"),
    (4, b"ftyp", "MP4 or QuickTime video", "video/mp4"),
    (
        0,
        b"\x1a\x45\xdf\xa3",
        "Matroska or WebM video",
        "video/webm",
    ),
    (0, b"II*\x00", "TIFF image", "image/tiff"),
    (0, b"MM\x00*", "TIFF image", "image/tiff"),
    (
        0,
        b"\x00\x00\x01\x00",
        "ICO icon",
        "image/vnd.microsoft.icon",
    ),
    (
        0,
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "Microsoft Office document (OLE2)",
        "application/x-ole-storage",
    ),
    (0, b"{\\rtf", "RTF document", "application/rtf"),
    (0, b"%!PS", "PostScript document", "application/postscript"),
    (
        0,
        b"\xac\xed\x00\x05",
        "Java serialized object",
        "application/x-java-serialized-object",
    ),
    (
        0,
        b"-----BEGIN ",
        "PEM (certificate or key)",
        "application/x-pem-file",
    ),
    (
        0,
        b"\x30\x82",
        "DER (certificate or key)",
        "application/pkix-cert",
    ),
    (257, b"ustar", "tar archive", "application/x-tar"),
    (0, b"\x78\x9c", "zlib compressed data", "application/zlib"),
    (0, b"\x78\xda", "zlib compressed data", "application/zlib"),
    (0, b"\x78\x01", "zlib compressed data", "application/zlib"),
];

/// The file type of the bytes `text` holds, read as hex, as Base64 or as its own bytes.
fn file_type(text: &str) -> Option<FileType> {
    let compact: String = text.split_whitespace().collect();
    let mut readings: Vec<(&str, Vec<u8>)> = Vec::new();
    if compact.len() >= 4
        && compact.len().is_multiple_of(2)
        && compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        readings.push((
            "hex",
            (0..compact.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&compact[i..i + 2], 16).ok())
                .collect(),
        ));
    } else if compact.len() >= 8 {
        if let Some(bytes) = decode_base64(&compact) {
            readings.push(("base64", bytes));
        }
    }
    readings.push(("text", text.as_bytes().to_vec()));
    readings.into_iter().find_map(|(reading, bytes)| {
        MAGIC
            .iter()
            // Two-byte magic in plain text ("MZ", "x\x01") is too weak to count
            .filter(|(_, magic, _, _)| reading != "text" || magic.len() >= 4)
            .find(|(offset, magic, _, _)| bytes.get(*offset..*offset + magic.len()) == Some(magic))
            .map(|(_, _, name, mime)| FileType {
                reading: reading.to_string(),
                name: name.to_string(),
                mime: mime.to_string(),
                bytes: bytes.len(),
            })
    })
}

/// Length, entropy, alphabet and character classes of `text`.
pub(crate) fn stats(text: &str) -> TextStats {
    let mut classes = CharClasses::default();
    let mut counts = std::collections::HashMap::new();
    let mut chars = 0usize;
    for c in text.chars() {
        chars += 1;
        *counts.entry(c).or_insert(0usize) += 1;
        match c {
            'a'..='z' => classes.lowercase += 1,
            'A'..='Z' => classes.uppercase += 1,
            '0'..='9' => classes.digits += 1,
            c if c.is_whitespace() => classes.whitespace += 1,
            c if c.is_ascii_punctuation() => classes.punctuation += 1,
            c if c.is_ascii_control() => classes.control += 1,
            _ => classes.non_ascii += 1,
        }
    }
    let entropy = if chars == 0 {
        0.0
    } else {
        let total = chars as f64;
        -counts
            .values()
            .map(|&n| {
                let p = n as f64 / total;
                p * p.log2()
            })
            .sum::<f64>()
    };
    TextStats {
        chars,
        bytes: text.len(),
        entropy_bits_per_char: (entropy * 1000.0).round() / 1000.0,
        alphabet: alphabet(text).to_string(),
        classes,
    }
}

/// The smallest common alphabet `text` fits.
fn alphabet(text: &str) -> &'static str {
    let whole = text.trim();
    // Only Base32 and Base64 have padding
    let body = whole.trim_end_matches('=');
    let all = |text: &str, f: fn(u8) -> bool| !text.is_empty() && text.bytes().all(f);
    if all(whole, |b| b == b'0' || b == b'1') {
        "binary"
    } else if all(whole, |b| b.is_ascii_digit()) {
        "decimal"
    } else if all(whole, |b| b.is_ascii_hexdigit()) {
        "hex"
    } else if all(body, |b| {
        b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)
    }) {
        "base32"
    } else if all(whole, |b| {
        b.is_ascii_alphanumeric() && !b"0OIl".contains(&b)
    }) {
        "base58"
    } else if all(body, |b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
    }) {
        "base64"
    } else if all(body, |b| {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
    }) {
        "base64url"
    } else if text
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) || b"\t\r\n".contains(&b))
    {
        "printable_ascii"
    } else if text.is_ascii() {
        "ascii"
    } else {
        "unicode"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_header_claims_and_dates() {
        // {"alg":"HS256","typ":"JWT"}.{"sub":"1234567890","name":"John Doe","iat":1516239022,"exp":4102444800}
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjQxMDI0NDQ4MDB9.c2lnbmF0dXJl";
        let explained = explain(token);
        assert_eq!(explained.kinds, ["jwt"]);
        let jwt = explained.jwt.unwrap();
        assert_eq!(jwt.algorithm.as_deref(), Some("HS256"));
        assert_eq!(jwt.claims["name"], "John Doe");
        assert_eq!(jwt.dates[1].claim, "iat");
        assert_eq!(jwt.dates[1].utc, "2018-01-18T01:30:22Z");
        assert_eq!(jwt.dates[0].utc, "2100-01-01T00:00:00Z");
        assert_eq!(jwt.expired, Some(false));
        assert_eq!(jwt.not_yet_valid, None);
        assert_eq!(jwt.signature_bytes, 9);
        assert!(explained.url.is_none());
    }

    #[test]
    fn expired_and_unsigned_jwt() {
        // {"alg":"none"}.{"exp":1000000000}
        let token = "eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDAwMDAwMDB9.";
        let jwt = explain(token).jwt.unwrap();
        assert_eq!(jwt.algorithm.as_deref(), Some("none"));
        assert_eq!(jwt.expired, Some(true));
        assert_eq!(jwt.signature_bytes, 0);
    }

    #[test]
    fn origin_trial_tokens() {
        // The token google.com sent, which expired in September 2025
        let explained = explain("A7vZI3v+Gz7JfuRolKNM4Aff6zaGuT7X0mf3wtoZTnKv6497cVMnhy03KDqX7kBz/q/iidW7srW31oQbBt4VhgoAAACUeyJvcmlnaW4iOiJodHRwczovL3d3dy5nb29nbGUuY29tOjQ0MyIsImZlYXR1cmUiOiJEaXNhYmxlVGhpcmRQYXJ0eVN0b3JhZ2VQYXJ0aXRpb25pbmczIiwiZXhwaXJ5IjoxNzU3OTgwODAwLCJpc1N1YmRvbWFpbiI6dHJ1ZSwiaXNUaGlyZFBhcnR5Ijp0cnVlfQ==");
        assert_eq!(explained.kinds, ["origin_trial"]);
        let expected = OriginTrialParts {
            version: 3,
            origin: "https://www.google.com:443".into(),
            feature: "DisableThirdPartyStoragePartitioning3".into(),
            expiry_unix: 1_757_980_800,
            expiry_utc: "2025-09-16T00:00:00Z".into(),
            expired: true,
            validity: "expired on 2025-09-16T00:00:00Z".into(),
            subdomains: true,
            third_party: true,
            usage: None,
            signature_checked: false,
        };
        assert_eq!(explained.origin_trial, Some(expected));

        // A made-up one of version 2, without a real signature, that is valid until 2038
        let json =
            r#"{"origin":"https://shop.example:8443","feature":"TeaPots","expiry":2147483647}"#;
        let bytes = [
            &[2; 65][..],
            &(json.len() as u32).to_be_bytes(),
            json.as_bytes(),
        ]
        .concat();
        use base64::Engine as _;
        let token = base64::engine::general_purpose::STANDARD.encode(bytes);
        let parts = explain(&format!(" {token}\n")).origin_trial.unwrap();
        assert_eq!(parts.version, 2);
        assert_eq!(parts.origin, "https://shop.example:8443");
        assert!(!parts.expired && !parts.subdomains && !parts.third_party);
        assert_eq!(parts.validity, "valid until 2038-01-19T03:14:07Z");
        // Cut off
        let cut = explain(&token[..token.len() - 4]);
        assert!(cut.kinds.is_empty() && cut.origin_trial.is_none());
    }

    #[test]
    fn url_parts() {
        let explained =
            explain("HTTPS://user:secret@xn--bcher-kva.example:8443/a%20b/c?q=caf%C3%A9+au+lait&flag&x=1#frag%21"); // codespell:ignore caf
        assert_eq!(explained.kinds, ["url"]);
        let url = explained.url.unwrap();
        assert_eq!(url.scheme, "https");
        assert_eq!(url.user.as_deref(), Some("user"));
        assert!(url.has_password);
        assert_eq!(url.host, "xn--bcher-kva.example");
        assert_eq!(url.host_unicode.as_deref(), Some("bücher.example"));
        assert_eq!(url.port, Some(8443));
        assert_eq!(url.path, "/a b/c");
        assert_eq!(url.query.len(), 3);
        assert_eq!(url.query[0].value, "café au lait");
        assert_eq!(url.query[1].name, "flag");
        assert_eq!(url.query[1].value, "");
        assert_eq!(url.fragment.as_deref(), Some("frag!"));
        // The password isn't repeated
        assert!(!serde_json::to_string(&url).unwrap().contains("secret"));
        assert!(explain("not a url").url.is_none());
        assert!(explain("http://[::1]:80/").url.is_some());
    }

    #[test]
    fn uuids() {
        let v4 = explain("{F47AC10B-58CC-4372-A567-0E02B2C3D479}")
            .uuid
            .unwrap();
        assert_eq!(v4.canonical, "f47ac10b-58cc-4372-a567-0e02b2c3d479");
        assert_eq!(v4.version, 4);
        assert_eq!(v4.version_name, "random");
        assert_eq!(v4.variant, "rfc_9562");
        assert_eq!(v4.created_utc, None);
        // RFC 9562's examples
        let v1 = explain("C232AB00-9414-11EC-B3C8-9F6BDECED846")
            .uuid
            .unwrap();
        assert_eq!(v1.version, 1);
        assert_eq!(v1.created_utc.as_deref(), Some("2022-02-22T19:22:22Z"));
        let v7 = explain("017F22E2-79B0-7CC3-98C4-DC0C0C07398F")
            .uuid
            .unwrap();
        assert_eq!(v7.version, 7);
        assert_eq!(v7.created_utc.as_deref(), Some("2022-02-22T19:22:22Z"));
        let v6 = explain("1EC9414C-232A-6B00-B3C8-9F6BDECED846")
            .uuid
            .unwrap();
        assert_eq!(v6.created_utc.as_deref(), Some("2022-02-22T19:22:22Z"));
        assert_eq!(
            explain("00000000-0000-0000-0000-000000000000")
                .uuid
                .unwrap()
                .version_name,
            "nil"
        );
    }

    #[test]
    fn percent_decoding_never_splits_characters() {
        assert_eq!(percent_decode("%é%4", false), "%é%4");
        assert_eq!(percent_decode("a%20b+c", true), "a b c");
        assert_eq!(percent_decode("%e2%98%95", false), "☕");
    }

    #[test]
    fn timestamps() {
        let seconds = explain("1700000000").timestamp.unwrap();
        assert_eq!(seconds.unit, "seconds");
        assert_eq!(seconds.utc, "2023-11-14T22:13:20Z");
        assert_eq!(
            explain("1700000000123").timestamp.unwrap().unit,
            "milliseconds"
        );
        assert!(explain("12345").timestamp.is_none());
        assert!(explain("0000000001").timestamp.is_none());
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(explain("192.168.1.1").ip_address.unwrap().scope, "private");
        assert_eq!(explain("8.8.8.8").ip_address.unwrap().scope, "public");
        assert_eq!(
            explain("::1").ip_address.unwrap(),
            IpParts {
                version: 6,
                scope: "loopback".into()
            }
        );
        assert_eq!(
            explain("2001:db8::1").ip_address.unwrap().scope,
            "documentation"
        );
        assert!(explain("999.1.1.1").ip_address.is_none());
    }

    #[test]
    fn ipv4_mapped_addresses_have_the_scope_of_their_ipv4_address() {
        assert_eq!(
            explain("::ffff:127.0.0.1").ip_address.unwrap(),
            IpParts {
                version: 6,
                scope: "loopback".into()
            }
        );
        assert_eq!(
            explain("::ffff:192.168.1.1").ip_address.unwrap().scope,
            "private"
        );
        assert_eq!(
            explain("::ffff:169.254.0.1").ip_address.unwrap().scope,
            "link_local"
        );
        assert_eq!(
            explain("::FFFF:8.8.8.8").ip_address.unwrap().scope,
            "public"
        );
        assert_eq!(
            explain("::ffff:0.0.0.0").ip_address.unwrap().scope,
            "unspecified"
        );
        // The same addresses in the hex form IPv6 allows
        assert_eq!(
            explain("::ffff:7f00:1").ip_address.unwrap().scope,
            "loopback"
        );
        assert_eq!(
            explain("::ffff:c0a8:101").ip_address.unwrap().scope,
            "private"
        );
        assert_eq!(
            explain("::ffff:0:0").ip_address.unwrap().scope,
            "unspecified"
        );
        // Only the mapped form: `::1` is still IPv6 loopback, not the IPv4 address 0.0.0.1
        assert_eq!(explain("::1").ip_address.unwrap().scope, "loopback");
    }

    #[test]
    fn file_types_by_magic_bytes() {
        let png = explain("89504e470d0a1a0a0000000d49484452").file.unwrap();
        assert_eq!(
            (png.reading.as_str(), png.name.as_str()),
            ("hex", "PNG image")
        );
        assert_eq!(png.bytes, 16);
        // "%PDF-1.7\n" in Base64
        let pdf = explain("JVBERi0xLjcK").file.unwrap();
        assert_eq!(
            (pdf.reading.as_str(), pdf.mime.as_str()),
            ("base64", "application/pdf")
        );
        let pem = explain("-----BEGIN CERTIFICATE-----\nMIIB...")
            .file
            .unwrap();
        assert_eq!(pem.reading, "text");
        assert!(explain("MZ is a word").file.is_none());
        assert!(explain("hello").file.is_none());
    }

    #[test]
    fn stats_of_any_text() {
        let explained = explain("Hello, World 42");
        assert!(explained.kinds.is_empty());
        let stats = explained.stats;
        assert_eq!((stats.chars, stats.bytes), (15, 15));
        assert_eq!(stats.classes.uppercase, 2);
        assert_eq!(stats.classes.lowercase, 8);
        assert_eq!(stats.classes.digits, 2);
        assert_eq!(stats.classes.whitespace, 2);
        assert_eq!(stats.classes.punctuation, 1);
        assert_eq!(stats.alphabet, "printable_ascii");
        assert!(stats.entropy_bits_per_char > 3.0);
        assert_eq!(explain("deadbeef").stats.alphabet, "hex");
        assert_eq!(explain("aGVsbG8=").stats.alphabet, "base64");
        assert_eq!(explain("0101").stats.alphabet, "binary");
        assert_eq!(explain("é").stats.classes.non_ascii, 1);
        assert_eq!(explain("aaaa").stats.entropy_bits_per_char, 0.0);
        assert!(explain("").kinds.is_empty());
        assert!(explain("anything").untrusted);
    }
}
