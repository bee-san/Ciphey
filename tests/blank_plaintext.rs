//! An empty text, or one of only whitespace, is never the answer. The Discord bot said "Your text
//! has been decoded" with nothing behind "The plaintext is:". It asked a web service that ran
//! Python Ciphey, didn't escape the `%` in the text, and showed the empty body of the error it
//! got as the plaintext. In Ciphey itself a crib or a wordlist could accept such a text.
//!
//! `Search::into_answer` is what `ciphey --json`, `ciphey-mcp`, the Python package and the website
//! share. The searches have different options, so they mustn't run at the same time.

use std::collections::HashSet;
use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus};
use ciphey::detection::{detect_plaintext, CheckerKind, DetectOptions};
use ciphey::search::{Search, SearchOptions};
use ciphey::{decode_with, DecodeOptions};
use serial_test::serial;

/// The text somebody sent to the bot. Its plaintext isn't known.
const SENT_TO_THE_BOT: &str = r#"4iIBn5h4Hp13>^<A^-pbK>%aJfPVrR30eTdezf^S^yV067K20U!VpIRF3wAOIJpcL4-51|a}<rUWwvApoHOTEhSU0!sjy!vFvRO8}wn@H#C2TTCWJOPLYOaM#(!$5I1Tg>+82|tTF#t@NB18kL2r>X>L<6e`G62#8kyQWy1v3DQRR915GXT;BEoK6I3p4<wW&(TGyp5t6667J12q8T5&>`nH2{u6O^^Tp3@!jokN^M;O#oGEF?9l<2Q~mPbpvY$HURJwh(rbh4>tgaL<R#7Hvs{%vH@d5jsO=dp#Y8m7ynEEjsRnJ(gcnG7ji2AjsRm}jsO=Gp#Y8m7ynEEjsRmw(gKbE7a%JDjsRm#jsO=7p#Y8m7XwTHjsRnl(g%(J7gZ|&jsRm#jsO>6p#Y8m7X?fJjsRnd(gltH7g{R-jsRmdjsO>8p#Y8m7uHMwjsRn6(gThF7eOlkjsRmqjsO=Bp#Y8m7xPR2jsRnp(gBVD7g#FjsRmdjsO=2p#Y8m7amLijsRoa(guzI7YZu?jsRmrjsO=Cp#Y8m7x7F0jsRmb(gcnG7cwgVjsRmijsO<}p#Y8m7Ys}QjsRm$(gKbE7c(mWjsRmejsO=9p#Y8m7Ya-OjsRm~(g%(J7a%JDjsRm%jsO<~p#Y8m7r#sZjsRnt(gltH7gQ?%jsRmpjsO<|p#Y8m7YIxMjsRmv(gThF7ceUTjsRl{jsO=zp#Y8m7x_#8jsRmO(gBVD7gQ?%jsRmijsO=Lp#Y8m7c)!%jsRm-(guzI7egxmjsRmrjsO=1p#Y8m7Y<ASjsRmd(gcnG7YZu?jsR5>RRL8PRRmQbRRiz<BA^)v;2?Nt;?j4;dG_A;e(T?iro!1mC0lDpf(U`j=Pn=)!Lu4H95n"#;

/// Base64 of a program in Whitespace that prints `hello world`
const PROGRAM: &str = "ICAgCQkgCSAgIAoJCiAgICAgCQkgIAkgCQoJCiAgICAgCQkgCQkgIAoJCiAgICAgCQkgCQkgIAoJCiAgICAgCQkgCQkJCQoJCiAgICAgCSAgICAgCgkKICAgICAJCQkgCQkJCgkKICAgICAJCSAJCQkJCgkKICAgICAJCQkgIAkgCgkKICAgICAJCSAJCSAgCgkKICAgICAJCSAgCSAgCgkKICAKCgo=";

/// Texts with nothing to read in them: spaces, tabs and line breaks, no-break and wide spaces
const BLANK: [&str; 6] = ["", " ", "     ", "\n", " \t\r\n ", "\u{a0}\u{2003}\u{3000}"];

/// Long enough for `cargo test`, which builds without optimisations
fn options() -> SearchOptions {
    SearchOptions::default().timeout(Duration::from_secs(30))
}

/// The answer for `input`, which has a plaintext to read exactly if its status is `decoded`
fn answer(input: &str, options: SearchOptions) -> DecodeOutput {
    let found = Search::new(input, options).unwrap().into_answer();
    let has_text = |text: &str| !text.trim().is_empty();
    assert_eq!(
        found.plaintext.as_deref().is_some_and(has_text),
        found.status == DecodeStatus::Decoded,
        "{input:?}: {found:?}"
    );
    assert!(found.alternatives.iter().all(|a| has_text(&a.plaintext)));
    found
}

#[test]
#[serial]
fn the_text_from_discord_is_never_decoded_into_nothing() {
    assert_eq!(SENT_TO_THE_BOT.len(), 877);
    answer(SENT_TO_THE_BOT, options());
    // As much of it as the bot sent: a `#` ends the query of an address
    answer(SENT_TO_THE_BOT.split('#').next().unwrap(), options());
    // Nothing in it is whitespace, so only a blank text could match this
    let blank = options().timeout(Duration::from_secs(5));
    let found = answer(SENT_TO_THE_BOT, blank.regex(r"^\s*$").unwrap());
    assert_ne!(found.status, DecodeStatus::Decoded);
}

#[test]
#[serial]
fn a_blank_input_is_no_answer() {
    for input in BLANK {
        let found = answer(input, options());
        assert_eq!(found.status, DecodeStatus::NotFound, "{input:?}");
        // `.*` also matches whatever a decoder makes of it, which is fine if there is something
        let short = || options().timeout(Duration::from_secs(2));
        for crib in [".*", r"\s", "^$"] {
            answer(input, short().regex(crib).unwrap());
        }
        let words: HashSet<String> = BLANK.iter().map(|blank| blank.to_string()).collect();
        answer(input, short().wordlist(words));
    }
}

#[test]
#[serial]
fn a_crib_that_matches_whitespace_finds_the_text_behind_it() {
    // The program itself is only whitespace, so it was the answer
    let found = answer(PROGRAM, options().regex(r"^[a-z\s]+$").unwrap());
    assert_eq!(found.plaintext.as_deref(), Some("hello world"));
    let path: Vec<&str> = found.path.iter().map(|s| s.decoder.as_str()).collect();
    assert_eq!(path, ["Base64", "Whitespace"]);
}

#[test]
#[serial]
fn the_hash_of_a_blank_word_is_not_cracked() {
    let words: HashSet<String> = ["", "   ", "zebra crossing"].map(String::from).into();
    let options = || options().wordlist(words.clone());
    // MD5 of the last word, of nothing and of three spaces
    let cracked = answer("a46726dc83cd6eea17dee6e420258319", options());
    assert_eq!(cracked.plaintext.as_deref(), Some("zebra crossing"));
    let search = Search::new("", options()).unwrap();
    for hash in [
        "d41d8cd98f00b204e9800998ecf8427e",
        "628631f07321b22d8c176c200c855e1b",
    ] {
        let decoded = search.run_decoder("hash", hash).unwrap();
        assert!(decoded.is_empty(), "{decoded:?}");
    }
}

#[test]
#[serial]
fn no_check_accepts_a_blank_text() {
    let words: HashSet<String> = BLANK.iter().map(|blank| blank.to_string()).collect();
    let all = DetectOptions::new()
        .regex(r"(?s)^.*$")
        .unwrap()
        .wordlist(words)
        .checkers(CheckerKind::ALL.iter().copied());
    for text in BLANK {
        assert_eq!(detect_plaintext(text, &all), None, "{text:?}");
        assert_eq!(detect_plaintext(text, &DetectOptions::new()), None);
    }
    // One decoder by itself still returns what it made, but not as a plaintext
    let crib = DecodeOptions::default();
    let decoded = decode_with("base64", "ICAgICAgICAgIA==", &crib).unwrap();
    assert_eq!(decoded.candidates[0].text, "          ");
    assert!(decoded.plaintext().is_none());
}
