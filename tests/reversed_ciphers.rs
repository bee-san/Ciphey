//! End-to-end tests for a text that was reversed and encrypted: the whole search has to find the
//! plaintext without a crib. It couldn't after #1163, which stopped it from looking behind most
//! pairs of ciphers.

mod common;

use common::assert_cracked;
use serial_test::serial;

/// The bench `medium` plaintext.
const LIGHTHOUSE: &str =
    "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";

/// Without spaces, with a name and a typing mistake that no word list has.
const NAMES: &str = "whatarethenamesofkiryuschikcenandichibanscrawfish";

/// Reads backwards as English for the checker, which has only the letters to go by.
const REASON: &str = "therewasanotherreasontooforheropposition";

#[test]
#[serial]
fn reversed_affine_is_cracked() {
    // a = 25, b = 6, which is Atbash and then a Caesar shift
    assert_cracked(
        "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk",
        NAMES,
        &["Reverse", "Affine"],
    );
    // a = 7, b = 3
    assert_cracked(
        ".arsxg d yqd pfv fag ,edj fag tqhsk yqd gathqyhj sfgmd fznxagathc ycx fag gd fj gffJ",
        LIGHTHOUSE,
        &["Reverse", "Affine"],
    );
    assert_cracked(
        "gffJ fj gd fag ycx fznxagathc sfgmd gathqyhj yqd tqhsk fag ,edj fag pfv yqd d .arsxg",
        LIGHTHOUSE,
        &["Reverse each word", "Affine"],
    );
    assert_cracked(
        "LmFyc3hnIGQgeXFkIHBmdiBmYWcgLGVkaiBmYWcgdHFoc2sgeXFkIGdhdGhxeWhqIHNmZ21kIGZ6bnhhZ2F0aGMgeWN4IGZhZyBnZCBmaiBnZmZK",
        LIGHTHOUSE,
        &["Base64", "Reverse", "Affine"],
    );
}

#[test]
#[serial]
fn reversed_beaufort_is_cracked() {
    // Key LEMON
    assert_cracked(
        ".elxyl l kbm ghd kfl ,wnc ixs hbenk kbm lehgzbdb xilgn kukxgvfydc lbq hgv te hb viaZ",
        LIGHTHOUSE,
        &["Reverse", "Beaufort"],
    );
    assert_cracked(
        "aaeldvaxpxwkfnxiaylyzwmauwkflxaouepjxixs",
        REASON,
        &["Reverse", "Beaufort"],
    );
}

#[test]
#[serial]
fn names_and_mistakes_are_no_obstacle() {
    // ROT47 with another shift made `=HATARETHENAMESOFKIR?;SCHIKCENANDICHIBANSCRA=FISH` of the
    // first one, which was the answer because the right one had too few known words
    assert_cracked(
        "nyolcgxiytghoniojtgtkiqoniyaexoqluyksgtknzkxgzgnc",
        NAMES,
        &["Reverse", "caesar"],
    );
    assert_cracked(
        "shrudzixhmzyrsxrwmzmvxprsxhfbirpulhvnzmvsgvizgzsd",
        NAMES,
        &["Reverse", "atbash"],
    );
}

#[test]
#[serial]
fn a_sentence_isnt_answered_backwards() {
    // Atbash and Affine by themselves give `noitisopporehrofootnosaerrehtonasawereht`, which was
    // the answer. The two steps can be undone in either order
    assert_cracked(
        "mlrgrhlkklivsilullgmlhzviivsglmzhzdvivsg",
        REASON,
        &["Reverse", "atbash"],
    );
    // a = 5, b = 8
    assert_cracked(
        "vawzwuaffapcrpahaazvauicppcrzaviuiocpcrz",
        REASON,
        &["Reverse", "Affine"],
    );
}
