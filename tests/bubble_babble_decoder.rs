//! End-to-end tests for the Bubble Babble decoder
//! (<https://github.com/bee-san/Ciphey/issues/936>): the whole search, as the CLI runs it,
//! has to find the plaintext through Bubble Babble.
//!
//! Unless a test says otherwise, the inputs were made with `encode` from npm `bubble_babble`
//! 0.2.0.

mod common;

use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn bubble_babble_is_cracked() {
    // The issue's example, and enc.bubblebabble.1 in benches/data/e2e/corpus-v1.tsv
    for (text, plaintext) in [
        ("xipak-herek-serid-batak-zusuk-sunex", "hello world"),
        (
            "xihak-minod-besol-hopak-fypad-bumal-daril-lurad-binik-zovad-bepyl-hirol-bysod-barel-konal-domel-gipuk-hamok-somyl-pivad-bonuk-zanod-vaxax",
            "The quick brown fox jumps over the lazy dog.",
        ),
    ] {
        assert_cracked(text, plaintext, &["Bubble Babble"]);
    }
}

#[test]
#[serial]
fn bubble_babble_flag_is_cracked() {
    assert_cracked(
        "xinik-samak-luval-bysef-borof-betak-vamif-fetok-darif-fylek-duvel-gasul-fyzax",
        "flag{pr0n0unc34bl3_byt3s}",
        &["Bubble Babble"],
    );
}

#[test]
#[serial]
fn bubble_babble_inside_base64_is_cracked() {
    assert_cracked("eGloYWstbWlub2QtYmVzb2wtaG9wYWstZnlwYWQtYnVtYWwtZGFyaWwtbHVyYWQtYmluaWstem92YWQtYmVweWwtaGlyb2wtYnlzb2QtYmFyZWwta29uYWwtZG9tZWwtZ2lwdWstaGFtb2stc29teWwtcGl2YWQtYm9udWstemFub3g=", FOX, &["Base64", "Bubble Babble"]);
}

#[test]
#[serial]
fn base64_inside_bubble_babble_is_cracked() {
    assert_cracked("xihig-lepyk-sodog-macif-cemyh-lyfyl-dodog-lydil-namof-fenal-hidyg-lakyl-kanag-fibul-cynuh-losyl-lumal-nibyl-kunuk-tohol-nidig-megok-zikeh-fybil-fukuh-mesuf-hudug-lugil-kakyl-lazef-tixox", FOX, &["Bubble Babble", "Base64"]);
}

#[test]
#[serial]
fn zlib_inside_bubble_babble_is_cracked() {
    // zlib.deflateSync(FOX)
    assert_cracked("xivan-sydes-nuduh-hupad-syfug-safah-kided-pidid-zefuh-fydys-roryh-bydad-pofod-tupuh-kydad-zadyd-tigod-mebeg-pynyd-giheh-hipup-gonup-lybub-bykot-sefyt-puxux", FOX, &["Bubble Babble", "Zlib"]);
}
