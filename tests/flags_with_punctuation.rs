//! Full searches for texts with the shape of a flag and punctuation in front of the braces.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// Caesar, Atbash and the rail fence keep the shape, so they don't take a flag without a flag word.
/// With punctuation it can be a sentence, which they found before `AXO-{...}` was a flag.
#[test]
#[serial]
fn sentences_in_braces_are_still_found() {
    for (text, plaintext, decoder) in [
        (
            "zl-grnz{qverpg pbasvqrq jura ynvq vasyhrapr}",
            "my-team{direct confided when laid influence}",
            "caesar",
        ),
        (
            "nb-gvzn{srmg zwezmgztv kirwv yvhrwv kllo}",
            "my-team{hint advantage pride beside pool}",
            "atbash",
        ),
        (
            "n:atc pcoe{hrce aelm iktcarman}",
            "note:{character came lamp nick}",
            "railfence",
        ),
    ] {
        assert_cracked(text, plaintext, &[decoder]);
    }
}

/// ASCII shift changed the symbols and gave `MY\rTEAM[AROUND?APPEARED]`, and ROT47 an answer with
/// two more steps.
#[test]
#[serial]
fn flags_in_words_are_found_as_they_are() {
    assert_cracked(
        "bXktdGVhbXthcm91bmRfYXBwZWFyZWR9",
        "my-team{around_appeared}",
        &["Base64"],
    );
    assert_cracked(
        "}ecidvda_yhtrow{-IAKES",
        "SEKAI-{worthy_advice}",
        &["Reverse"],
    );
    assert_cracked(
        "7=28\\L<:?50E9:?807:?2==J0AC6D:56?EN",
        "flag-{kind_thing_finally_president}",
        &["rot47"],
    );
}
