//! Tests for the library API for running one decoder: one per decoder, then keys,
//! [`decode_with`] and the shape of the results.

use std::collections::HashSet;

use super::*;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::english::EnglishChecker;
use crate::decoders::crack_results::CandidateKeys;
use crate::decoders::DECODER_MAP;
use crate::detection::CheckerKind;
use crate::filtration_system::get_all_decoders;

/// Asserts that Ciphey's checks accepted `expected` as the first candidate.
#[track_caller]
fn assert_plaintext(decoded: &Decoded, expected: &str) {
    let plaintext = decoded
        .plaintext()
        .unwrap_or_else(|| panic!("no plaintext in {decoded:#?}"));
    assert_eq!(plaintext.text, expected, "{decoded:#?}");
    assert!(
        std::ptr::eq(plaintext, &decoded.candidates[0]),
        "the plaintext isn't first: {decoded:#?}"
    );
}

/// Asserts that the first candidate is `expected`, whether or not the checks accepted it.
#[track_caller]
fn assert_first(decoded: &Decoded, expected: &str) {
    let first = decoded
        .candidates
        .first()
        .unwrap_or_else(|| panic!("no candidates in {decoded:#?}"));
    assert_eq!(first.text, expected, "{decoded:#?}");
}

/// The key of the accepted candidate.
#[track_caller]
fn plaintext_key(decoded: &Decoded) -> &str {
    decoded
        .plaintext()
        .and_then(|plaintext| plaintext.key.as_deref())
        .unwrap_or_else(|| panic!("no plaintext with a key in {decoded:#?}"))
}

/// `decode_with` with a key, unwrapped.
#[track_caller]
fn with_key(decoder: &str, text: &str, key: &str) -> Decoded {
    decode_with(decoder, text, &DecodeOptions::with_key(key))
        .unwrap_or_else(|error| panic!("{decoder} with key {key:?}: {error}"))
}

/// The reason `decode_with` gives for rejecting `key`.
#[track_caller]
fn key_error(decoder: &str, text: &str, key: &str) -> String {
    match decode_with(decoder, text, &DecodeOptions::with_key(key)) {
        Err(CipheyError::InvalidKey { reason, .. }) => reason,
        other => panic!("{decoder} with key {key:?} should be an invalid key: {other:?}"),
    }
}

/// English encrypted with the Vigenère key CRYPTII, long enough for the cracker
const VIGENERE_CRYPTII: &str = "Ck jdp tqiyr, p vib'u gsebta gonpgl bq tmkxz uqjr dy bpg \
    vvehamf jsgyikg fd xma mavq. Iam lqdchmqk err wta zckftk xwqi adewz xzqxhv ipu mceg byf \
    rnima qw adgm kgcjh, hxbkdgoxl nqi qtgaqvztxmg bq sjjx ivf pcaewekjf vkmmp; zrh tjqnzrn \
    mw lkjrxgockjf qxbegvl gxl ipu egxmv kj jxfqbgu.";

/// English enciphered with the Vigenère autokey primer HELLO (pycipher's `Autokey`, on the
/// letters)
const VIGENERE_AUTOKEY_HELLO: &str = "Kiqpbg xmi rdla aeld hb tsp qflapg al wlan tqd dblq la \
    iywqe nux zpepiw gztyrp ocluiej, kpzr xtsp ofcv ep tjo dsxw.";

/// English encrypted with the Beaufort key CASTLE (issue #1002's vectors, checked with
/// pycipher 0.5.2), long enough for the cracker
const BEAUFORT_CASTLE: &str = "Zwnpyb jto plmj esia qx hlp jekhhp ll zawg lrz teii wj gfadt \
    jto chtuwn rxtiof tunufob, sxyn ntat baqj sq jto jhan.";

// Every decoder

#[test]
fn every_decoder_in_the_search_has_a_function() {
    let searched: HashSet<String> = get_all_decoders()
        .components
        .iter()
        .map(|decoder| decoder.get_name().to_string())
        .collect();
    let mapped: HashSet<String> = DECODER_MAP
        .keys()
        .filter(|&&name| name != "Default decoder")
        .map(|name| name.to_string())
        .collect();
    let listed: HashSet<String> = list_decoders()
        .iter()
        .map(|info| info.name.to_string())
        .collect();
    let mut missing: Vec<&String> = searched
        .union(&mapped)
        .filter(|n| !listed.contains(*n))
        .collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "give {missing:?} a function in src/decoders/api/functions.rs (decoder_functions!)"
    );
    assert_eq!(listed, searched, "list_decoders and the search differ");
    assert_eq!(listed, mapped, "list_decoders and DECODER_MAP differ");
    assert_eq!(
        list_decoders().len(),
        listed.len(),
        "a decoder is listed twice"
    );
}

#[test]
fn decoders_are_described_by_themselves_and_sorted() {
    let functions: Vec<&str> = list_decoders().iter().map(|info| info.function).collect();
    let mut sorted = functions.clone();
    sorted.sort_unstable();
    assert_eq!(functions, sorted);

    for info in list_decoders() {
        let decoder = DECODER_MAP[info.name].get::<()>();
        assert_eq!(info.description, decoder.get_description(), "{}", info.name);
        assert_eq!(info.link, decoder.get_link(), "{}", info.name);
        assert_eq!(&info.tags, decoder.get_tags(), "{}", info.name);
        assert!(!info.description.is_empty(), "{}", info.name);
    }
}

#[test]
fn names_and_aliases_are_unique() {
    let mut seen = HashSet::new();
    for info in list_decoders() {
        // The name and function may be the same name, but no two decoders may share one
        let own: HashSet<String> = info.names().map(normalise).collect();
        for name in own {
            assert!(seen.insert(name.clone()), "{name:?} names two decoders");
        }
        assert!(
            decoder_info(info.function).is_some_and(|found| found.name == info.name),
            "{}",
            info.function
        );
    }
}

#[test]
fn crackers_with_keys_take_keys() {
    let keyed: Vec<&str> = list_decoders()
        .iter()
        .filter(|info| info.accepts_key())
        .map(|info| info.function)
        .collect();
    assert_eq!(
        keyed,
        [
            "affine",
            "beaufort",
            "bifid",
            "caesar",
            "four_square",
            "fractionated_morse",
            "hill",
            "monoalphabetic_substitution",
            "nihilist_substitution",
            "playfair",
            "railfence",
            "rot47",
            "trifid",
            "two_square",
            "vigenere",
            "vigenere_autokey",
            "xor_repeating_key",
            "xor_single_byte",
        ]
    );
    for info in list_decoders() {
        assert_eq!(info.accepts_key(), info.key_format.is_some());
    }
}

// One test per decoder

#[test]
fn a1z26_decodes() {
    assert_first(&a1z26("1-20-20-1-3-11-1-20-4-1-23-14"), "ATTACKATDAWN");
    assert!(a1z26("1 2 3 x 4 5 6").is_empty());
}

#[test]
fn aaencode_decodes() {
    // aaencode("hello world") in the utf-8.jp and npm aaencode-cli spellings
    let programs: Vec<&str> = [
        include_str!("../../../tests/test_fixtures/aaencode_utf8jp.tsv"),
        include_str!("../../../tests/test_fixtures/aaencode_npm.tsv"),
    ]
    .iter()
    .flat_map(|file| file.lines())
    .filter_map(|line| line.strip_prefix("hello world\t"))
    .collect();
    assert_eq!(programs.len(), 2);
    for program in programs {
        assert_plaintext(&aaencode(program), "hello world");
    }
    assert_eq!(decoder_info("aadecode").unwrap().name, "AAEncode");
}

#[test]
fn adfgx_cracks() {
    // pycipher's ADFGX example: its default square, key GERMAN
    let decoded = adfgx("FFDGDFADDFAGAGGDAGAFDXDXDFDGDAXDDAGGDGDFAGDADDGDDADXDXGX");
    assert_plaintext(&decoded, "DEFENDTHEEASTWALLOFTHECASTLE");
    assert_eq!(
        plaintext_key(&decoded),
        "square=PHQGMEAYLNOFDXKRCVSZWBUTI; key=CBFDAE"
    );
    let info = decoder_info("adfgvx").unwrap();
    assert_eq!(info.name, "ADFGX / ADFGVX");
    // The Wikipedia ADFGVX example: the checker doesn't take ATTACKAT1200AM for English,
    // so it comes back as the first unconfirmed candidate
    assert_first(&adfgx("DGDDDAGDDGAFADDFDADVDVFAADVX"), "ATTACKAT1200AM");
    assert!(adfgx("hello world").is_empty());
}

#[test]
fn affine_cracks() {
    let decoded = affine("Jffg jf dmgfs gaf gxtd edsgp");
    assert_plaintext(&decoded, "Meet me after the toga party");
    assert_eq!(plaintext_key(&decoded), "a=7, b=3");
}

#[test]
fn ascii85_decodes() {
    assert_plaintext(&ascii85("<~BOu!rD]j7BEbo7~>"), "hello world");
    assert_plaintext(&ascii85("BOu!rD]j7BEbo7"), "hello world");
}

#[test]
fn ascii_shift_cracks() {
    let decoded = ascii_shift("olssv'~vysk");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "7 (mod 256)");
    // Python Ciphey's mod 128 vector
    let decoded = decode_with(
        "byte shift",
        "\"?FFIzGSzH;G?zCMz<??z;H>z#zFCE?z>IAz;H>z;JJF?z;H>zNL??",
        &DecodeOptions::default(),
    )
    .expect("byte shift is an alias");
    assert_plaintext(
        &decoded,
        "Hello my name is bee and I like dog and apple and tree",
    );
    assert_eq!(plaintext_key(&decoded), "90 (mod 128)");
    // dCode's example: Athena doesn't identify ASCII_CODE, but it is the first candidate
    let decoded = ascii_shift("SeU[[qUaVW");
    assert_first(&decoded, "ASCII_CODE");
    assert_eq!(decoded.candidates[0].key.as_deref(), Some("18 (mod 256)"));
    // English isn't an ASCII shift
    assert!(ascii_shift("The quick brown fox jumps over the lazy dog").is_empty());
}

#[test]
fn atbash_decodes() {
    assert_plaintext(
        &atbash("Draziwh olev zgyzhs kfaaovh"),
        "Wizards love atbash puzzles",
    );
}

#[test]
fn backslash_escapes_decode() {
    assert_plaintext(
        &backslash_escapes(r"\124\150\145 \x71\x75\x69\x63\x6b brown fox"),
        "The quick brown fox",
    );
}

#[test]
fn baconian_decodes() {
    let decoded = baconian("10001 00100 00010 10000 00100 10010");
    assert_plaintext(&decoded, "SECRET");
    assert_eq!(plaintext_key(&decoded), "standard, 0=A 1=B");
}

#[test]
fn base100_decodes() {
    assert_plaintext(&base100("👟👜👣👣👦🐗👮👦👩👣👛"), "hello world");
}

#[test]
fn base2048_decodes() {
    let decoded = base2048("ڵϠɲණæஊಢࢷ");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "qntm");
    let decoded = base2048("ӜțƘ໐û౩ൻট");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "rust-base2048");
}

#[test]
fn base32_decodes() {
    assert_plaintext(
        &base32("KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWO==="),
        "The quick brown fox jumps over the lazy dog",
    );
}

#[test]
fn base32768_decodes() {
    assert_plaintext(&base32768("媒腻㐤┖ꈳ埳"), "hello world");
}

#[test]
fn base32_variants_decodes() {
    let decoded =
        base32_variants("ktwgkedtqiwsg43ycj3g675qrbug66bypj4s4hdurbzzc3m1rb4go3jyptozw6jyctzsq");
    assert_plaintext(&decoded, "The quick brown fox jumps over the lazy dog");
    assert_eq!(plaintext_key(&decoded), "z-base-32");
}

#[test]
fn base36_decodes() {
    assert_plaintext(&base36("fuvrsivvnfrbjwajo"), "hello world");
    assert_plaintext(&base36("FUVRSIVVNFRBJWAJO"), "hello world");
}

#[test]
fn base45_decodes() {
    assert_plaintext(&base45("+8D VD82EK4F.KEA2"), "hello world");
    assert_eq!(decoder_info("rfc9285").unwrap().name, "Base45");
}

#[test]
fn base58_bitcoin_decodes() {
    assert_plaintext(&base58_bitcoin("StV1DL6CwTryKyV"), "hello world");
}

#[test]
fn base58_flickr_decodes() {
    assert_plaintext(&base58_flickr("rTu1dk6cWsRYjYu"), "hello world");
}

#[test]
fn base58_monero_decodes() {
    assert_plaintext(&base58_monero("JTmsyNwG6XQ1fS9Z"), "hello world");
}

#[test]
fn base58_ripple_decodes() {
    assert_plaintext(&base58_ripple("StVrDLaUATiyKyV"), "hello world");
}

#[test]
fn base62_decodes() {
    let decoded = base62("AAwf93rvy4aWQVw");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "0-9A-Za-z");
    let decoded = base62("aaWF93RVY4AwqvW");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "0-9a-zA-Z");
    assert_eq!(decoder_info("b62").unwrap().name, "Base62");
}

#[test]
fn base64_decodes() {
    assert_plaintext(&base64("aGVsbG8gd29ybGQ="), "hello world");
    // URL-safe Base64
    assert_first(
        &base64("SXMgdGhpcyBVUkwtc2FmZT8gWWVzOiB-fn4-Pj4"),
        "Is this URL-safe? Yes: ~~~>>>",
    );
}

#[test]
fn base64_alt_decodes() {
    let decoded = base64_alt("J4VZ653pOKBf647mPrRi64NjS0/eRKpkQm/jRaJm65FcNG/gMLdt64FjNk==");
    assert_plaintext(&decoded, "The quick brown fox jumps over the lazy dog");
    assert_eq!(plaintext_key(&decoded), "itoa64 / crypt(3)");
}

#[test]
fn base65536_decodes() {
    assert_first(
        &base65536("𒅓鹨𖡮𒀠啦ꍢ顡啫𓍱𓁡𠁴唬𓍪鱤啥𖥭𔐠𔕯ᔮ"),
        "Sphinx of black quartz, judge my vow.",
    );
}

#[test]
fn base69_decodes() {
    assert_plaintext(&base69("0AZAtABBeB8A-AyB3AXBIBBBgAAAAA3="), "hello world");
}

#[test]
fn base85_decodes() {
    assert_first(
        &base85("Q*dZ$Zg?PXW*}m0VPk6`adlyGbb2fxYIS61Wgu;NAa-weE&"),
        "Sphinx of black quartz, judge my vow.",
    );
}

#[test]
fn base91_decodes() {
    assert_plaintext(&base91("TPwJh>Io2Tv!lE"), "hello world");
}

#[test]
fn base92_decodes() {
    assert_plaintext(&base92("Fc_$aOTdKnsM*k"), "hello world");
}

#[test]
fn base_n_decodes() {
    let decoded = base_n("10212 10202 11000 11000 11010 1012 11102 11010 11020 11000 10201");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "base 3");
    assert_eq!(
        decoder_info("ternary").unwrap().name,
        "Base-N character codes"
    );
}

#[test]
fn baudot_decodes() {
    let decoded = baudot("10100 00001 10010 10010 11000 00100 10011 11000 01010 10010 01001");
    assert_plaintext(&decoded, "HELLO WORLD");
    assert_eq!(plaintext_key(&decoded), "MSB-first, US-TTY");
}

#[test]
fn beaufort_cracks() {
    let decoded = beaufort(BEAUFORT_CASTLE);
    assert_plaintext(
        &decoded,
        "Defend the east wall of the castle at dawn and hold it until the relief column \
         arrives, then fall back to the keep.",
    );
    assert_eq!(plaintext_key(&decoded), "CASTLE");
    // Too short for a 13-letter key: 28 letters, about two per key letter
    assert!(beaufort("CKMPVCPVWPIWUJOGIUAPVWRIWUUK")
        .plaintext()
        .is_none());
    assert!(beaufort("aGVsbG8gd29ybGQ=").is_empty());
}

#[test]
fn bech32_decodes() {
    // The same text in Bech32m
    assert_plaintext(&bech32("ciphey1dpjkcmr0ypmk7unvvsqj97rz"), "hello world");
    assert_eq!(decoder_info("bech32m").unwrap().name, "Bech32");
}

#[test]
fn bifid_cracks() {
    let decoded = bifid("UAEOLWRINS");
    assert_plaintext(&decoded, "FLEEATONCE");
    assert_eq!(plaintext_key(&decoded), "BGWKZQPNDSIOAXEFCLUMTHYVR");
    assert!(bifid("hello world").is_empty());
}

#[test]
fn big_integer_decodes() {
    assert_plaintext(
        &big_integer(
            "flag = 50937517511040843800057610630687734629648772740622533002167079526478786571835272839786109",
        ),
        "flag{long_to_bytes_is_not_encryption}",
    );
    assert_eq!(
        decoder_info("long_to_bytes").unwrap().name,
        "Big integer to bytes"
    );
}

#[test]
fn binary_decodes() {
    assert_plaintext(
        &binary("01010011011100000110100001101001011011100111100000100000011011110110011000100000011000100110110001100001011000110110101100100000011100010111010101100001011100100111010001111010"),
        "Sphinx of black quartz",
    );
}

#[test]
fn bitwise_rotate_cracks() {
    let decoded = bitwise_rotate("979a939390df88908d939b");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "NOT");
    assert_eq!(decoder_info("ror").unwrap().name, "Bitwise rotate / NOT");
}

#[test]
fn braille_decodes() {
    assert_plaintext(&braille("⠓⠑⠇⠇⠕⠀⠺⠕⠗⠇⠙"), "hello world");
}

#[test]
fn brainfuck_runs() {
    assert_first(
        &brainfuck("++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++."),
        "Hello World!\n",
    );
}

#[test]
fn brainfuck_dialects_run() {
    // dCode's ReverseFuck example
    let decoded = brainfuck_dialects(
        "----------]<-<---<-------<---------->>>>+[<<<------------,+++++++++++++,<++++++++++++++,>,<++++,-,>,",
    );
    assert_first(&decoded, "REVERSE");
    assert_eq!(decoded.candidates[0].key.as_deref(), Some("ReverseFuck"));
    assert!(brainfuck_dialects("hello world").is_empty());
    assert_eq!(decoder_info("pikalang").unwrap().name, "Brainfuck dialects");
}

#[test]
fn bubble_babble_decodes() {
    // A test vector of the draft
    assert_plaintext(&bubble_babble("xigak-nyryk-humil-bosek-sonax"), "Pineapple");
    assert_eq!(decoder_info("BubbleBabble").unwrap().name, "Bubble Babble");
    assert!(bubble_babble("hello").is_empty());
}

#[test]
fn burrows_wheeler_decodes() {
    // The row of the text in the table, counted from 0
    let decoded = burrows_wheeler("olhdrellwo , 3");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "index=3");
    assert_eq!(
        decoder_info("BWT").unwrap().name,
        "Burrows-Wheeler Transform"
    );
    assert!(burrows_wheeler("hello world").is_empty());
}

#[test]
fn bzip2_decompresses() {
    // Python: base64.b64encode(bz2.compress(b"flag{bzip2_block_sorting}"))
    assert_plaintext(
        &bzip2("QlpoOTFBWSZTWWimefAAAAOLgBAAAAC5rdwaIAAxTJiZBkYUABso2o0tbq4WS6BPmU+BXUPi7kinChINFM8+AA=="),
        "flag{bzip2_block_sorting}",
    );
    // bz2.compress(b"The quick brown fox jumps over the lazy dog").hex(), by its alias
    let decoded = decode_with(
        "bz2",
        "425a6839314159265359459dee610000041380400004003ffffff0200031468680000031e9a9a64c8611b46d4762620849ed7aa1536565b125e3e260b1f89839dd4c096f9ce85dc914e142411677b984",
        &DecodeOptions::default(),
    )
    .unwrap();
    assert_plaintext(&decoded, "The quick brown fox jumps over the lazy dog");
    assert!(bzip2("hello").is_empty());
}

#[test]
fn jjencode_decodes() {
    // jjencode("$", "a"), the shortest program
    let program = r#"$=~[];$={___:++$,$$$$:(![]+"")[$],__$:++$,$_$_:(![]+"")[$],_$_:++$,$_$$:({}+"")[$],$$_$:($[$]+"")[$],_$$:++$,$$$_:(!""+"")[$],$__:++$,$_$:++$,$$__:({}+"")[$],$$_:++$,$$$:++$,$___:++$,$__$:++$};$.$_=($.$_=$+"")[$.$_$]+($._$=$.$_[$.__$])+($.$$=($.$+"")[$.__$])+((!$)+"")[$._$$]+($.__=$.$_[$.$$_])+($.$=(!""+"")[$.__$])+($._=(!""+"")[$._$_])+$.$_[$.$_$]+$.__+$._$+$.$;$.$$=$.$+(!""+"")[$._$$]+$.__+$._+$.$+$.$$;$.$=($.___)[$.$_][$.$_];$.$($.$($.$$+"\""+$.$_$_+"\"")())();"#;
    assert_first(&jjencode(program), "a");
    assert_eq!(decoder_info("jjdecode").unwrap().name, "JJEncode");
}

#[test]
fn jsfuck_evaluates() {
    // "false"[0] + "undefined"[0] + "undefined"[1]
    // (https://github.com/bee-san/Ciphey/issues/987)
    assert_first(
        &jsfuck("(![]+[])[+[]]+([][[]]+[])[+[]]+([][[]]+[])[+!+[]]"),
        "fun",
    );
    assert_eq!(decoder_info("JSFuck").unwrap().function, "jsfuck");
}

#[test]
fn caesar_cracks() {
    let decoded = caesar("Ijkjsi ymj jfxy bfqq tk ymj hfxyqj");
    assert_plaintext(&decoded, "Defend the east wall of the castle");
    // The shift that decodes it: 26 - 5
    assert_eq!(plaintext_key(&decoded), "21");
}

#[test]
fn chuck_norris_decodes() {
    let encoded = "0 00 00 0 0 0 00 000 0 00 00 00 0 0 00 0 0 000 00 0 0 00 00 00 0 00 00 0 0 00 00 00 0 00 00 0 0 0000 00 0 0 0 00 00000 0 000 00 0 0 00000 00 0 0 0000000 00 00 0 0 00 0 0 00 00 0 0 00 00 00 0 00 00 00 0 0 00 00";
    assert_plaintext(&chuck_norris(encoded), "hello world");
    assert_first(&chuck_norris("0 0 00 0000 0 00"), "C");
    assert_eq!(decoder_info("unary").unwrap().name, "Chuck Norris unary");
}

#[test]
fn cisco_type7_decodes() {
    assert_plaintext(&cisco_type7("02050D480809"), "cisco");
    // The example of https://github.com/bee-san/Ciphey/issues/949, a password the checks
    // don't take for plaintext
    assert_first(&cisco_type7("073C345C1D1B2A5614000E1845"), "Sup3rS3cret!");
    assert_eq!(decoder_info("type7").unwrap().name, "Cisco Type 7");
}

#[test]
fn citrix_ctx1_decodes() {
    assert_plaintext(
        &citrix_ctx1("MNGIKIANMEGBKIANMHGCOHECJADFPPFKINCIOBEEIFCA"),
        "hello world",
    );
}

#[test]
fn columnar_transposition_cracks() {
    // http://practicalcryptography.com/ciphers/columnar-transposition-cipher/, key GERMAN
    let decoded = columnar_transposition("nalcxehwttdttfseeleedsoaxfeahl");
    assert_plaintext(&decoded, "defendtheeastwallofthecastlexx");
    assert_eq!(plaintext_key(&decoded), "columns=6, order=3-2-6-4-1-5");
    assert_eq!(
        decoder_info("columnar").unwrap().name,
        "Columnar Transposition"
    );
    // Already English
    assert!(columnar_transposition("defendtheeastwallofthecastle").is_empty());
}

#[test]
fn double_transposition_cracks() {
    // The issue's example: ZEBRAS and then STRIPE
    let decoded = double_transposition(
        "TFANWSLEIESEHTIFTDESTOWATWFARAIHTDESETNTGIAAIIEGTATNTOGWCHOHIESOETSTEOHLEHSFAEIELSSSEIOMWHUATOOYOHABSKFOWOTWHOTHANCISTSPHBTSOWFEAREWMCIFREESSSAFESEIISTOSESIDPTNWTLHEIFSOIMOTF",
    );
    assert_plaintext(
        &decoded,
        "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONOFLIGHTITWASTHESEASONOFDARKNESS",
    );
    assert_eq!(
        plaintext_key(&decoded),
        "columns=6, order=6-3-2-4-1-5; columns=6, order=5-6-4-2-3-1"
    );
    assert_eq!(decoder_info("double").unwrap().name, "Double Transposition");
    // Already English
    assert!(double_transposition("defendtheeastwallofthecastle").is_empty());
}

#[test]
fn core_socialist_values_decodes() {
    assert_plaintext(
        &core_socialist_values("公正爱国公正平等公正友善公正公正友善公正公正诚信平等文明富强法治法治公正诚信平等法治文明公正诚信文明公正自由"),
        "hello world",
    );
    assert_eq!(
        decoder_info("社会主义核心价值观").unwrap().name,
        "Core Socialist Values"
    );
}

#[test]
fn decimal_decodes() {
    assert_plaintext(
        &decimal("String.fromCharCode(102,108,97,103,123,100,101,99,105,109,97,108,125)"),
        "flag{decimal}",
    );
}

#[test]
fn dna_codon_decodes() {
    // RNA, unspaced: the stop codons UAA are spaces
    assert_plaintext(
        &dna_codon("ACACACAUAAGCUAAAUAAGCUAAGCAUAAAGCGAAUGCAGAGAAACAUAAAUGGAAAGCAGCGCAGGAGAA"),
        "THIS IS A SECRET MESSAGE",
    );
    // The issue example has no stop codons; Athena doesn't identify CIPHEYISFAST, but it
    // is still the one candidate
    assert_first(
        &dna_codon("TGC ATA CCA CAC GAA TAC ATA AGC TTC GCA AGC ACA"),
        "CIPHEYISFAST",
    );
    let found = decoder_info("codons").expect("an alias");
    assert_eq!(found.name, "DNA Codon");
}

#[test]
fn dna_nucleotide_decodes() {
    // bases = "TGCA"
    let decoded = dna_nucleotide("GCTGGAGTGAGTGCTGGCTAGCCATCTTGCTGGAGTTCTTGCGTGCTGGAGAGCAC");
    assert_plaintext(&decoded, "attack at dawn");
    assert_eq!(plaintext_key(&decoded), "A=11 C=10 G=01 T=00");
    // The issue's example isn't identified, but the usual assignment comes first, and every
    // reading has its key
    let decoded = dna_nucleotide("CGGACGGC");
    assert_first(&decoded, "hi");
    let key = decoded.candidates[0].key.as_deref();
    assert_eq!(key, Some("A=00 C=01 G=10 T=11"));
}

#[test]
fn dtmf_decodes() {
    // LemmeKnow takes the keys for a phone number
    assert_plaintext(
        &dtmf("697-1209 852-1336 941-1336 941-1336 770-1336 770-1336 770-1336 697-1209 697-1336 697-1477 770-1209"),
        "18005551234",
    );
    // dCode's example: the keys aren't identified, but they are still the first candidate
    assert_first(
        &dtmf("1633-941/1633-852/1336-941/1633-941/1477-697"),
        "DC0D3",
    );
}

#[test]
fn ebcdic_decodes() {
    let decoded = ebcdic("888593939640a6969993844f");
    assert_plaintext(&decoded, "hello world!");
    assert_eq!(plaintext_key(&decoded), "cp500");
    assert_eq!(decoder_info("cp037").unwrap().name, "EBCDIC");
}

#[test]
fn four_square_cracks() {
    let decoded = four_square("FYGMKYHOBXMFKKKIMD");
    assert_plaintext(&decoded, "HELPMEOBIWANKENOBI");
    assert_eq!(plaintext_key(&decoded), "EXAMPLE KEYWORD");
    assert!(four_square("hello world").is_empty());
}

#[test]
fn fractionated_morse_cracks() {
    // Practical Cryptography's example
    let decoded = fractionated_morse("ESOAVVLJRSSTRX");
    assert_plaintext(&decoded, "DEFEND THE EAST");
    assert_eq!(plaintext_key(&decoded), "ROUNDTABLE");
    assert!(fractionated_morse("hello world").is_empty());
}

#[test]
fn gzip_decompresses() {
    assert_plaintext(
        &gzip("1f8b08000000000002ff0bc94855484ecc4e55c82c564854c8c94cd551482a2d5128c900f2535293f35332f3d2417245a98939004bd5f6822c000000"),
        "The cake is a lie, but this decoding is real",
    );
}

#[test]
fn hexadecimal_decodes() {
    assert_plaintext(
        &hexadecimal("54686520717569636B2062726F776E20666F78206A756D7073206F76657220746865206C617A7920646F67"),
        "The quick brown fox jumps over the lazy dog",
    );
}

#[test]
fn hexdump_decodes() {
    assert_plaintext(
        &hexdump(
            "00000000  48 65 6c 6c 6f 2c 20 57  6f 72 6c 64 21           |Hello, World!|\n0000000d",
        ),
        "Hello, World!",
    );
}

#[test]
fn hill_cracks() {
    let decoded = hill("VLFTLWVGACOCLZKHLVVMPBKIIZJRWFPZGXANTUCLBXVTJSYNVGAPEXUSPNCLOMNNNCARIS");
    assert_plaintext(
        &decoded,
        "DEFENDTHEEASTWALLOFTHECASTLEATDAWNANDHOLDITUNTILTHERELIEFCOLUMNARRIVES",
    );
    assert_eq!(plaintext_key(&decoded), "[[5,8],[17,3]]");
    // The issue's example: 20 unspaced letters, which the English checker scores by
    // their quadgrams
    let decoded = hill("XTPJPUOUCKEGFCURFTYH");
    assert_plaintext(&decoded, "SHORTMESSAGEFORHILLX");
    assert_eq!(plaintext_key(&decoded), "[[3,3],[2,5]]");
    assert!(hill("hello world").is_empty());
}

#[test]
fn html_entities_decode() {
    assert_first(
        &html_entities("&#72;&#101;&#108;&#108;&#111;&#32;&#38;&#97;&#109;&#112;&#59;&#32;&#103;&#111;&#111;&#100;&#98;&#121;&#101;"),
        "Hello &amp; goodbye",
    );
}

#[test]
fn jwt_decodes() {
    let decoded =
        jwt("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWxpY2UiLCJhZG1pbiI6dHJ1ZX0.");
    assert_plaintext(&decoded, r#"{"user":"alice","admin":true}"#);
    assert_eq!(plaintext_key(&decoded), r#"{"alg":"none","typ":"JWT"}"#);
    let detection = decoded.candidates[0].detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::JwtStructure);
    assert_eq!(detection.description, "JSON Web Token");
}

#[test]
fn json_after_binary_decodes() {
    let decoded = json_after_binary("VbAa93sidXNlciI6ImFsaWNlIn0=");
    assert_plaintext(&decoded, r#"{"user":"alice"}"#);
    // Without the binary data it's plain Base64
    assert!(json_after_binary("eyJ1c2VyIjoiYWxpY2UifQ==").is_empty());
}

#[test]
fn origin_trial_token_decodes() {
    // Chromium's own test token, and one with a wrong version
    let token = "Ap+Q/Qm0ELadZql+dlEGSwnAVsFZKgCEtUZg8idQC3uekkIeSZIY1tftoYdrwhqj7FO5L22sNvkZZnacLvmfNwsAAABZeyJvcmlnaW4iOiAiaHR0cHM6Ly92YWxpZC5leGFtcGxlLmNvbTo0NDMiLCAiZmVhdHVyZSI6ICJGcm9idWxhdGUiLCAiZXhwaXJ5IjogMTQ1ODc2NjI3N30=";
    assert_plaintext(
        &origin_trial_token(token),
        r#"{"origin": "https://valid.example.com:443", "feature": "Frobulate", "expiry": 1458766277}"#,
    );
    assert!(origin_trial_token(&token.replacen("Ap", "Bp", 1)).is_empty());
    assert_eq!(
        decoder_info("origin trial").unwrap().name,
        "Origin Trial Token"
    );
}

#[test]
fn kenny_code_decodes() {
    assert_plaintext(
        &kenny_code("Fmpmfpmppffm pmpmffpmfpmfmppmpm Pmpmppppppppffm!"),
        "They killed Kenny!",
    );
    assert!(kenny_code("They killed Kenny!").is_empty());
    assert_eq!(decoder_info("kennyspeak").unwrap().name, "Kenny code");
}

#[test]
fn keyboard_layout_decodes() {
    let decoded = keyboard_layout("itssg vgksr");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "ABC→QWE");
    // No layout makes plain English more English-like, so nothing comes back
    assert!(keyboard_layout("hello world").is_empty());
}

#[test]
fn keyboard_shift_cracks() {
    let decoded = keyboard_shift("<rry ,r sy fsem");
    assert_plaintext(&decoded, "Meet me at dawn");
    assert_eq!(plaintext_key(&decoded), "QWERTY right 1");
    let decoded = keyboard_shift("y3oo9 294oe");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "QWERTY up");
    assert!(keyboard_shift("😀😀😀😀").is_empty());
}

#[test]
fn leetspeak_decodes() {
    assert_plaintext(&leetspeak("l337 5p34k 15 3l173"), "leet speak is elite");
    assert_plaintext(&leetspeak("7|-|3 |<3y 15 |-|3r3"), "the key is here");
    // English with numbers in it isn't leet
    assert!(leetspeak("I have 2 cats and 3 dogs").is_empty());
}

#[test]
fn lz4_decompresses() {
    assert_plaintext(
        &lz4("BCJNGGhAJQAAAAAAAACOJQAAgENpcGhleSBkZWNvbXByZXNzZXMgbHo0IGZpbGVzIGZvciB5b3UAAAAA"),
        "Ciphey decompresses lz4 files for you",
    );
}

#[test]
fn lz_string_decompresses() {
    assert_plaintext(
        &lz_string("MISwDgFgpgngBAJygQwCYGc4BsBeBadAFwRADsBzbMga0wDMB7BOGBgVyA"),
        "Ciphey reads lz-string links for you",
    );
}

#[test]
fn malbolge_runs() {
    // Prints `42` in the original interpreter
    assert_first(
        &malbolge(
            r#"bCBA@?>=<;:9876543210/.-,+*)('&%$#"!~}|{zyxwvutsrqponmlkjihgfedcba`_^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@?!=65:98765432+0/(L,%$H5"#,
        ),
        "42",
    );
    assert!(malbolge("hello world").is_empty());
}

#[test]
fn manchester_decodes() {
    let decoded = manchester("01101001100101010110100101100110011010011010010101101001101001010110100110101010010110010101010101101010011010100110100110101010011010100101100101101001101001010110100101100101");
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "G. E. Thomas, 8-bit");
    assert_first(&manchester("10011010011010101001011001101001"), "Hi");
    assert_eq!(
        decoder_info("phase_encoding").unwrap().name,
        "Manchester code"
    );
}

#[test]
fn microsoft_script_decodes() {
    assert_plaintext(
        &microsoft_script("#@~^FAAAAA==\\ko$K6,Jt\x7FV^GPSW.V9JEAcAAA==^#~@"),
        "MsgBox \"hello world\"",
    );
    assert_eq!(
        decoder_info("vbe").unwrap().name,
        "Microsoft Script Encoder"
    );
}

#[test]
fn mime_encoded_word_decodes() {
    assert_first(
        &mime_encoded_word("=?utf-8?b?Q2Fmw6kgb2zDqSDigJMgcsOpc3Vtw6k=?="),
        "Café olé – résumé",
    );
    assert_first(
        &mime_encoded_word("=?ISO-8859-1?Q?Gr=FC=DFe_aus_K=F6ln?="),
        "Grüße aus Köln",
    );
}

#[test]
fn modhex_decodes() {
    assert_plaintext(
        &modhex("hhhrhbhiinikecighdebhneeikgvhtechfhjeeijit"),
        "flag{y0ub1k3y_m0dh3x}",
    );
    assert_eq!(decoder_info("yubikey").unwrap().name, "Modhex");
}

#[test]
fn monoalphabetic_substitution_cracks() {
    // Not the text of the doc test: the cracker remembers the letter patterns it has seen
    let decoded = monoalphabetic_substitution(
        "Qda ifeozox bzk klv otk z pfkcia rablrao ex kzja, pl qllip qdzq zioazrx hklv vdzq \
         qdax zoa illhfkc zq kl ilkcao dzua ql pazobd slo fq. Haxp vloh qll, vdak xlt dzua \
         qdaj.",
    );
    assert_plaintext(
        &decoded,
        "The library can now run a single decoder by name, so tools that already know what \
         they are looking at no longer have to search for it. Keys work too, when you have \
         them.",
    );
    assert_eq!(plaintext_key(&decoded), "ZEBRASCDF?HIJKL??OPQTUV?X?");
}

#[test]
fn morbit_cracks() {
    // The ACA's example, with the keyword WISECRACK
    let decoded = morbit("27435 88151 28274 65679 378");
    assert_plaintext(&decoded, "ONCE UPON A TIME");
    assert_eq!(
        decoded.plaintext().unwrap().key.as_deref(),
        Some("..=9 .-=5 .x=8 -.=4 --=2 -x=7 x.=1 x-=3 xx=6")
    );
    assert!(morbit("hello world").is_empty());
}

#[test]
fn morse_decodes() {
    assert_plaintext(
        &morse(".---- ----. ..--- .-.-.- .---- -.... ---.. .-.-.- ----- .-.-.- .----"),
        "192.168.0.1",
    );
}

#[test]
fn multi_tap_decodes() {
    assert_plaintext(
        &multi_tap("44-33-555-555-666 9-666-777-555-3"),
        "HELLO WORLD",
    );
}

#[test]
fn nato_phonetic_decodes() {
    assert_plaintext(
        &nato_phonetic("Hotel Echo Lima Lima Oscar  Whiskey Oscar Romeo Lima Delta "),
        "hello world",
    );
    assert_first(&nato_phonetic("Delta-Hotel-Niner-Eight"), "dh98");
    assert!(nato_phonetic("hello world").is_empty());
}

#[test]
fn nihilist_substitution_cracks() {
    // Square CIPHER, key PAGE
    let decoded =
        nihilist_substitution("65364650573646264663424756665227453774596537646628447559353363");
    assert_plaintext(&decoded, "WHENTHECLOCKSTRIKESTWELVEATTACK");
    assert_eq!(plaintext_key(&decoded), "square=CIPHER, key=PAGE");
    assert!(nihilist_substitution("hello world").is_empty());
}

#[test]
fn null_cipher_decodes() {
    let decoded =
        null_cipher("Help Everyone Love Lots Of Wildlife: Observe Raptors, Lizards, Deer.");
    assert_plaintext(&decoded, "HELLOWORLD");
    assert_eq!(plaintext_key(&decoded), "first letter of each word");
    // Every 3rd letter
    assert_plaintext(
        &null_cipher("Hat ebbl idla powl waro rero tlot dog"),
        "HELLOWORLD",
    );
    // English with nothing hidden in it, and text with too few words
    assert!(null_cipher(
        "The quick brown fox jumps over the lazy dog while the cat sleeps on the warm windowsill."
    )
    .is_empty());
    assert!(null_cipher("hello world").is_empty());
    let found = decoder_info("acrostic").expect("an alias");
    assert_eq!(found.name, "Null cipher");
}

#[test]
fn octal_decodes() {
    assert_plaintext(
        &octal("124 150 145 40 161 165 151 143 153 40 142 162 157 167 156 40 146 157 170 40 152 165 155 160 163 40 157 166 145 162 40 164 150 145 40 154 141 172 171 40 144 157 147"),
        "The quick brown fox jumps over the lazy dog",
    );
}

#[test]
fn ook_runs() {
    // The Hello World program on https://esolangs.org/wiki/Ook!, in short Ook!
    assert_plaintext(
        &ook(". ? . . . . . . . . . . . . . . . . . . ! ? ? . . . . . . . . . . . . . . . . . . ? ! ! ? ! ? . ! . . ? . . . . . . . . . . . . . . ! ? ? . . . . . . . . . . ? ! ! ? ! ? . . . ! . . . . . . . . . . . . . . . ! . ! . . . . . . . ! . . ? . ? . ? . . . . . . . . . . . . . . . . ! ? ? . . . . . . . . . . ? ! ! ? ! ? . ! . . ? . ? . ? . . . . . . . . . . . . . . . . . . . . ! ? ? . . . . . . . . . . . . . . . . . . . . ? ! ! ? ! ? . ! ! ! ! ! ! ! . ? . ? . ? . ? . ! . . . . . . . ! . ! ! ! ! ! ! ! ! ! ! ! ! ! . ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! . . ? . ? . . ! ."),
        "Hello World!",
    );
    assert!(ook("hello world").is_empty());
    assert_eq!(decoder_info("Ook").unwrap().name, "Ook!");
}

#[test]
fn periodic_table_decodes() {
    assert_plaintext(&periodic_table("32 28 92 16"), "GENIUS");
    let decoded = decode_with("atomic numbers", "TaPoGe", &DecodeOptions::default()).unwrap();
    assert_eq!(decoded.candidates[0].text, "73 84 32");
    assert!(periodic_table("119 120 121").is_empty());
}

#[test]
fn pig_latin_decodes() {
    assert_plaintext(
        &pig_latin("Eetmay emay atway ethay oldway ighthouselay"),
        "Meet me at the old lighthouse",
    );
    assert!(pig_latin("Meet me at the old lighthouse").is_empty());
    assert_eq!(decoder_info("igpay atinlay").unwrap().name, "Pig Latin");
}

#[test]
fn playfair_cracks() {
    // Wikipedia's example is far too short to crack: its 26 letters give no candidates
    assert!(playfair("BMODZBXDNABEKUDMUIXMMOUVIF").is_empty());
    assert!(playfair("hello world").is_empty());
    // Cracking 300 letters is the doc test and the decoder's own tests
}

#[test]
fn polybius_decodes() {
    let decoded = polybius("DF AX FA FA FG  XD FG GD FA AG");
    assert_plaintext(&decoded, "HELLO WORLD");
    assert_eq!(
        plaintext_key(&decoded),
        "5x5 I=J, row-column, letters ADFGX"
    );
    // Unidentified: both row-column readings come back, without keys
    let decoded = polybius("25 41 53 55  51 52 54 35");
    assert!(decoded.plaintext().is_none(), "{decoded:#?}");
    let texts: Vec<&str> = decoded.candidates.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(texts, ["KQXZ VWYP", "JQXZ VWYP"]);
}

#[test]
fn porta_cracks() {
    // pycipher 0.5.2 Porta('SECRET').encipher(...), case and spaces kept
    let decoded = porta("Vtsl on we fpt fus svdk apzt lfa"); // codespell:ignore fpt
    assert_plaintext(&decoded, "Meet me at the old east wall now");
    assert_eq!(plaintext_key(&decoded), "SECRET");
    assert_eq!(decoder_info("della porta").unwrap().name, "Porta");
    // ROT13 is a Caesar cipher
    assert!(porta("Zrrg zr ng gur byq rnfg jnyy abj").is_empty());
}

#[test]
fn punycode_decodes() {
    assert_first(&punycode("xn--bcher-kva"), "bücher");
    assert_first(
        &punycode("Schne Gre aus Mnchen-iwb41ctei"),
        "Schöne Grüße aus München",
    );
}

#[test]
fn quoted_printable_decodes() {
    assert_first(
        &quoted_printable("Gr=C3=BC=C3=9Fe aus K=C3=B6ln, sch=C3=B6ne Gr=C3=BC=C3=9Fe"),
        "Grüße aus Köln, schöne Grüße",
    );
}

#[test]
fn railfence_cracks() {
    assert_plaintext(&railfence("Hoo!el,Wrdl l"), "Hello, World!");
}

#[test]
fn raw_deflate_inflates() {
    // Python: zlib.compressobj(9, zlib.DEFLATED, -15), as Base64 and as hex
    let fox = "The quick brown fox jumps over the lazy dog";
    assert_plaintext(
        &raw_deflate("C8lIVSgszUzOVkgqyi/PU0jLr1DIKs0tKFbIL0stUigBSuckVlUqpOSnAwA="),
        fox,
    );
    assert_plaintext(
        &raw_deflate(
            "0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a70300",
        ),
        fox,
    );
    assert!(raw_deflate("hello world").is_empty());
    assert_eq!(decoder_info("raw_inflate").unwrap().name, "Raw DEFLATE");
}

#[test]
fn redefence_cracks() {
    // The example of the American Cryptogram Association
    let decoded = redefence("IIWRI LCPEC LFDHV AEIR");
    assert_plaintext(&decoded, "CIVILWARFIELDCIPHER");
    assert_eq!(plaintext_key(&decoded), "rails=3, order=2-1-3, offset=0");
    // A rail fence without a key
    assert!(redefence("WECRLTEERDSOEEFEAOCAIVDEN").is_empty());
}

#[test]
fn reverse_decodes() {
    assert_plaintext(&reverse("sdrawkcab si siht"), "this is backwards");
}

#[test]
fn reverse_each_word_decodes() {
    assert_plaintext(&reverse_each_word("siht si sdrawkcab"), "this is backwards");
    // Not the plaintext, but what was asked for
    let decoded = reverse_each_word("sdrawkcab si siht");
    assert!(decoded.plaintext().is_none());
    assert_eq!(decoded.candidates[0].text, "backwards is this");
    assert!(reverse_each_word("sdrawkcab").is_empty());
    let info = decoder_info("reverse words").unwrap();
    assert_eq!(info.name, "Reverse each word");
}

#[test]
fn rot18_cracks() {
    let decoded = rot18("V jnf obea va 6430 naq zbirq gb Ybaqba va 7552");
    assert_plaintext(&decoded, "I was born in 1985 and moved to London in 2007");
    assert_eq!(plaintext_key(&decoded), "letters 13, digits 5");
    // ROT5 alone, of an IPv4 address
    let decoded = decode_with("rot5", "647.613.5.6", &DecodeOptions::default()).unwrap();
    assert_plaintext(&decoded, "192.168.0.1");
    assert_eq!(plaintext_key(&decoded), "letters 0, digits 5");
    // ROT13 with an ordinary number in it is Caesar's: nothing comes back
    assert!(rot18("Ebgngr zr 13 cynprf!").is_empty());
    assert!(rot18("Uryyb jbeyq").is_empty());
}

#[test]
fn rot47_cracks() {
    assert_plaintext(&rot47("wt{{~ (~#{s"), "HELLO WORLD");
}

#[test]
fn rot8000_decodes() {
    assert_plaintext(&rot8000("籑籮籵籵籸 籠籸类籵籭"), "Hello World");
    assert!(rot8000("Hello World").is_empty());
}

#[test]
fn route_transposition_cracks() {
    let decoded = route_transposition(
        "M  ge hbh y eaoh mtret tetltai i haot dhfdanmenr t otnnga dcmhlueid pk heeisrg t,ea.",
    );
    assert_plaintext(
        &decoded,
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
    );
    assert_eq!(plaintext_key(&decoded), "7 columns");
    let decoded = decode_with("scytale", "HOLEWDLOLR", &DecodeOptions::default()).unwrap();
    assert_plaintext(&decoded, "HELLOWORLD");
    // Already English, and not letters
    assert!(route_transposition("hello world").is_empty());
    assert!(route_transposition("4d656c6c6f20776f726c64").is_empty());
}

#[test]
fn runic_decodes() {
    assert_plaintext(&runic("ᚺᛖᛚᛚᛟ ᚹᛟᚱᛚᛞ"), "hello world");
    let decoded = decode_with("futhark", "ᚲᚨᛏ", &DecodeOptions::default()).unwrap();
    assert_eq!(decoded.candidates[0].text, "cat");
    assert!(runic("hello world").is_empty());
}

#[test]
fn skip_cracks() {
    let lighthouse =
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.";
    // Every 11th character, starting at the 31st
    let decoded = skip(
        "agn dehtrah tmlsdba htifhgt eeh nekoedenrpa. gtt hat omd er   ii,nMthe te  oui mycal",
    );
    assert_plaintext(&decoded, lighthouse);
    assert_eq!(plaintext_key(&decoded), "skip=11, start=30");
    assert_eq!(decoder_info("jump cipher").unwrap().name, "Skip");
    // Already English
    assert!(skip(lighthouse).is_empty());
}

#[test]
fn soundex_cracks() {
    assert_plaintext(
        &soundex("T000 F420 I200 H350 I500 T000 G635"),
        "the flag is hidden in the garden",
    );
    assert!(soundex("the flag is hidden in the garden").is_empty());
    assert_eq!(decoder_info("American Soundex").unwrap().name, "Soundex");
}

#[test]
fn standard_galactic_alphabet_decodes() {
    assert_plaintext(&standard_galactic_alphabet("⍑ᒷꖎꖎ𝙹 ∴𝙹∷ꖎ↸"), "hello world");
    let decoded = decode_with(
        "galactic",
        "ℸ ̣ ⍑ᒷ ᑑ⚍╎ᓵꖌ ʖ∷𝙹∴リ ⎓𝙹 ̇/",
        &DecodeOptions::default(),
    )
    .expect("galactic is an alias");
    assert_plaintext(&decoded, "the quick brown fox");
}

#[test]
fn symbol_substitution_decodes() {
    // "hello" in binary, with A for 0 and B for 1
    assert_plaintext(
        &symbol_substitution("ABBABAAAABBAABABABBABBAAABBABBAAABBABBBB"),
        "hello",
    );
}

#[test]
fn t9_decodes() {
    assert_plaintext(
        &t9("843 3524 47 443336 46 843 427336"),
        "the flag is hidden in the garden",
    );
    // No reading of one four-letter word is accepted, so the 3 best come back
    let ranked: Vec<String> = t9("4663")
        .candidates
        .into_iter()
        .map(|candidate| candidate.text)
        .collect();
    assert_eq!(ranked, ["good", "gone", "home"]);
    // By name or alias
    for name in ["T9", "t9", "predictive_text", "Predictive text"] {
        let decoded = decode_with(name, "43556 96753", &DecodeOptions::default()).unwrap();
        assert_plaintext(&decoded, "hello world");
    }
}

#[test]
fn pollux_decodes() {
    // "HELLO WORLD" with `. = 1 4 7, - = 2 5 8, x = 3 6 9 0` (issue #1000 example)
    let decoded = pollux("7774640754467514028890485358201240751738773");
    let plaintext = decoded
        .plaintext()
        .unwrap_or_else(|| panic!("no plaintext in {decoded:#?}"));
    assert_eq!(plaintext.text, "HELLO WORLD");
    assert_eq!(
        plaintext.key.as_deref(),
        Some(". = 1 4 7, - = 2 5 8, x = 3 6 9 0")
    );

    // Empty input produces no candidates (Pollux only takes digits).
    assert!(pollux("").is_empty());
    // Non-digit input produces no candidates.
    assert!(pollux("hello world").is_empty());
}

#[test]
fn tap_code_decodes() {
    assert_plaintext(
        &tap_code(".. ...  . .....  ... .  ... .  ... ...."),
        "HELLO",
    );
    assert_eq!(decoder_info("knock code").unwrap().name, "Tap Code");
}

#[test]
fn trifid_cracks() {
    let decoded = trifid("SUEFE CPHSE GYYJI XIMFO FOCEJ LBSP");
    assert_plaintext(&decoded, "DEFENDTHEEASTWALLOFTHECASTLE.");
    assert_eq!(
        plaintext_key(&decoded),
        "EPSDUCVWYM.ZLKXNBTFGORIJHAQ, period=5"
    );
    assert!(trifid("hello world").is_empty());
}

#[test]
fn trithemius_cracks() {
    // Start 3, step 2
    let decoded = trithemius("KJSUZ JDIEY");
    assert_plaintext(&decoded, "HELLO WORLD");
    assert_eq!(plaintext_key(&decoded), "start=3, step=+2");
    let info = decoder_info("progressive caesar").unwrap();
    assert_eq!(info.name, "Trithemius");
    // ROT13 is a Caesar cipher
    assert!(trithemius("Uryyb jbeyq").is_empty());
}

#[test]
fn twin_hex_decodes() {
    // The README of https://github.com/htr-tech/0xTwin
    assert_plaintext(
        &twin_hex("2uk2h36s42zt3tr32r4pg43t3gf2mh3l42s26w0"),
        "FLAG{THIS_IS_TWIN_CIPHER}",
    );
    assert_eq!(decoder_info("TwinHex").unwrap().name, "Twin Hex");
    assert!(twin_hex("hello").is_empty());
}

#[test]
fn two_square_cracks() {
    let decoded = two_square("HEDLXWSDJYANHOTKDG");
    assert_plaintext(&decoded, "HELPMEOBIWANKENOBI");
    assert_eq!(plaintext_key(&decoded), "EXAMPLE KEYWORD, vertical");
    assert_eq!(decoder_info("double playfair").unwrap().name, "Two-square");
    assert!(two_square("hello world").is_empty());
}

#[test]
fn unicode_escapes_decode() {
    assert_first(
        &unicode_escapes(r"na\u00efve r\u{e9}sum\U000000E9 \U0001F600"),
        "naïve résumé 😀",
    );
}

#[test]
fn unicode_fancy_text_decodes() {
    assert_plaintext(&unicode_fancy_text("ⓗⓔⓛⓛⓞ ⓦⓞⓡⓛⓓ"), "hello world");
    assert_first(&unicode_fancy_text("𝐅𝐥𝐚𝐠 𝟐𝟎𝟐𝟒"), "Flag 2024");
    assert!(unicode_fancy_text("naïve résumé").is_empty());
}

#[test]
fn upside_down_text_decodes() {
    assert_plaintext(&upside_down_text("¡pꞁɹoM 'oꞁꞁǝH"), "Hello, World!");
    assert_first(&upside_down_text("ᔭ96І ɯooᴚ"), "Room 1964");
    assert!(upside_down_text("naïve résumé").is_empty());
}

#[test]
fn url_decodes() {
    assert_first(
        &url("https%3A%2F%2Fexample.com%2F%3Fq%3Dhello%20world%26x%3D1"),
        "https://example.com/?q=hello world&x=1",
    );
    assert_plaintext(&url("hello%20world%21"), "hello world!");
}

#[test]
fn utf16_decodes() {
    let decoded = utf16(
        "\0T\0h\0e\0 \0q\0u\0i\0c\0k\0 \0b\0r\0o\0w\0n\0 \0f\0o\0x\0 \0j\0u\0m\0p\0s\0 \0o\0v\0e\0r\0 \0t\0h\0e\0 \0l\0a\0z\0y\0 \0d\0o\0g",
    );
    assert_plaintext(&decoded, "The quick brown fox jumps over the lazy dog");
    assert_eq!(plaintext_key(&decoded), "BE");
}

#[test]
fn utf7_decodes() {
    assert_plaintext(
        &utf7("flag+AHs-utf7+AF8-is+AF8-7bit+AH0-"),
        "flag{utf7_is_7bit}",
    );
    assert_first(&utf7("Entw&APw-rfe"), "Entwürfe");
    assert_eq!(decoder_info("IMAP-UTF-7").unwrap().name, "UTF-7");
    assert!(utf7("C++ or C").is_empty());
}

#[test]
fn uuencode_decodes() {
    assert_plaintext(&uuencode("+:&5L;&\\@=V]R;&0"), "hello world");
}

#[test]
fn vigenere_cracks() {
    let decoded = vigenere(VIGENERE_CRYPTII);
    assert_plaintext(
        &decoded,
        "At low light, a cat's pupils expand to cover most of the exposed surface of its \
         eyes. The domestic cat has rather poor color vision and only two types of cone \
         cells, optimized for sensitivity to blue and yellowish green; its ability to \
         distinguish between red and green is limited.",
    );
    assert_eq!(plaintext_key(&decoded), "CRYPTII");
    // Short texts give the key search too little to go on
    assert!(vigenere("Lxfopv ef rnhr").plaintext().is_none());
}

#[test]
fn vigenere_autokey_cracks() {
    let decoded = vigenere_autokey(VIGENERE_AUTOKEY_HELLO);
    assert_plaintext(
        &decoded,
        "Defend the east wall of the castle at dawn and hold it until the relief column \
         arrives, then fall back to the keep.",
    );
    assert_eq!(plaintext_key(&decoded), "HELLO");
    assert_eq!(decoder_info("autoclave").unwrap().name, "Vigenere Autokey");
    // Wikipedia's example is too short to crack: 12 letters for a 7 letter primer
    assert!(vigenere_autokey("QNXEPVYTWTWP").is_empty());
}

#[test]
fn word_search_decodes() {
    let decoded = word_search(
        "laqdtlrj\nwrljavop\nnsoddjcl\ngayevaka\nztobtnen\nuupogete\nsrtcajmt\nanljxchy",
    );
    assert_plaintext(&decoded, "rocket meteor planet saturn");
    assert_eq!(plaintext_key(&decoded), "columns=8");
    assert!(word_search("Meet me at the old lighthouse after midnight").is_empty());
    assert_eq!(decoder_info("word-search").unwrap().name, "Word search");
}

#[test]
fn xor_repeating_key_cracks() {
    let decoded = xor_repeating_key(
        "32111713061f530417520115040b4f52041a174501000c1a1445171a00541e041301451b1545171a00541d0a11060d11010b430204070045141b111c531c0c074b",
    );
    assert_plaintext(
        &decoded,
        "Attack at dawn, and bring the maps of the northern pass with you.",
    );
    assert_eq!(plaintext_key(&decoded), "secret");
}

#[test]
fn whitespace_runs() {
    // Prints `hello world`, in the letters dCode shows
    let program = "SSSTTSTSSSLTLSSSSSTTSSTSTLTLSSSSSTTSTTSSLTLSSSSSTTSTTSSLTLSSSSSTTSTTTTLTLSSSSSTSSSSSLTLSSSSSTTTSTTTLTLSSSSSTTSTTTTLTLSSSSSTTTSSTSLTLSSSSSTTSTTSSLTLSSSSSTTSSTSSLTLSSLLL";
    assert_plaintext(&whitespace(program), "hello world");
    let blanks = program
        .replace('S', " ")
        .replace('T', "\t")
        .replace('L', "\n");
    assert_plaintext(&whitespace(&blanks), "hello world");
    assert!(whitespace("hello\n\tworld").is_empty());
}

#[test]
fn xor_single_byte_cracks() {
    let decoded = xor_single_byte("Z09PXgpHTwpIUwpeQk8KRUZOCkVLQQpeWE9PCkteCkRFRUQ=");
    assert_plaintext(&decoded, "Meet me by the old oak tree at noon");
    assert_eq!(plaintext_key(&decoded), "0x2a");
}

#[test]
fn xxencode_decodes() {
    assert_plaintext(&xxencode("9O4JgP4wURqxmP4E+"), "hello world");
    assert_eq!(decoder_info("xx").unwrap().name, "Xxencode");
}

#[test]
fn xz_decompresses() {
    // Python's base64.b64encode(lzma.compress(text))
    assert_plaintext(
        &xz("/Td6WFoAAATm1rRGAgAhARYAAAB0L+WjAQAjQ2lwaGV5IGRlY29tcHJlc3NlcyB4eiBmaWxlcyBmb3IgeW91ANWdCe2kvED8AAE8JAUodm8ftvN9AQAAAAAEWVo="),
        "Ciphey decompresses xz files for you",
    );
    // The same with format=lzma.FORMAT_ALONE: the key says it was a .lzma file
    let decoded =
        xz("XQAAgAD//////////wAhmkoGmgT0kqaVxNRi4D4s2W7dv/JFvLMypcYxoDq43Wq7wlr//wRQAAA=");
    assert_plaintext(&decoded, "Ciphey decompresses lzma files too");
    assert_eq!(plaintext_key(&decoded), "LZMA-alone");
    assert_eq!(decoder_info("lzma").unwrap().name, "XZ");
}

#[test]
fn yenc_decodes() {
    assert_plaintext(
        &yenc("\u{92}\u{8F}\u{96}\u{96}\u{99}J\u{A1}\u{99}\u{9C}\u{96}\u{8E}"),
        "hello world",
    );
    // Base64 of a message with its header, made with npm yencode
    assert_plaintext(
        &yenc("PXliZWdpbiBsaW5lPTEyOCBzaXplPTExIG5hbWU9aGVsbG8udHh0DQqSj5aWmUqhmZyWjg0KPXllbmQgc2l6ZT0xMSBjcmMzMj0wZDRhMTE4NQ=="),
        "hello world",
    );
    assert_eq!(decoder_info("yEncode").unwrap().name, "yEnc");
    assert!(yenc("hello").is_empty());
}

#[test]
fn yunying_decodes() {
    assert_plaintext(
        &yunying("21084210842042108820108840884108401088408108421084208821"),
        "CONGRATULATIONS",
    );
    // CTF Wiki's example: Athena doesn't identify WELLDONE, but it is still the first
    // candidate
    assert_first(&yunying("8842101220480224404014224202480122"), "WELLDONE");
    assert!(yunying("8 5 12 12 15").is_empty());
}

#[test]
fn z85_decodes() {
    assert_plaintext(&z85("nm=QNzY&b1A+]nf"), "Hello World!");
}

#[test]
fn zalgo_text_decodes() {
    // The issue's example (https://github.com/bee-san/Ciphey/issues/972)
    assert_plaintext(
        &zalgo_text(
            "h\u{300}\u{30d}\u{31a}e\u{307}\u{314}\u{321}l\u{30e}\u{31b}\u{328}l\u{315}\u{322}\
             \u{32f}o\u{31c}\u{329}\u{336} \u{323}\u{330}\u{33d}w\u{32a}\u{337}\u{344}o\u{331}\
             \u{33e}\u{34b}r\u{338}\u{345}\u{352}l\u{33f}\u{34c}\u{359}d\u{346}\u{353}\u{360}",
        ),
        "hello world",
    );
    assert!(zalgo_text("cafe\u{301}").is_empty());
}

#[test]
fn zero_width_decodes() {
    // The bits of each byte, U+200B for 0 and U+200C for 1, with U+200D between the
    // bytes, hidden in a cover text (https://github.com/bee-san/Ciphey/issues/973)
    let hidden = "hello world"
        .bytes()
        .map(|byte| {
            format!("{byte:08b}")
                .replace('0', "\u{200b}")
                .replace('1', "\u{200c}")
        })
        .collect::<Vec<_>>()
        .join("\u{200d}");
    let decoded = zero_width(&format!("Nothing{hidden} to see here"));
    assert_plaintext(&decoded, "hello world");
    assert_eq!(plaintext_key(&decoded), "separator U+200D, U+200B=0");
    assert_eq!(decoder_info("zwsp").unwrap().name, "Zero-width");
}

#[test]
fn zlib_inflates() {
    assert_plaintext(
        &zlib("eJxzzizISK1UyMxLy0ksSS1WqMrJTFIoLilKTcwtVkjLL1KozC8FAPwuDa0="),
        "Ciphey inflates zlib streams for you",
    );
}

#[test]
fn zstandard_decompresses() {
    assert_plaintext(
        &zstandard("KLUv/SAmMQEAQ2lwaGV5IGRlY29tcHJlc3NlcyB6c3RkIGZpbGVzIGZvciB5b3U="),
        "Ciphey decompresses zstd files for you",
    );
    assert_eq!(decoder_info("zstd").unwrap().name, "Zstandard");
    assert!(zstandard("hello").is_empty());
}

// Keys

#[test]
fn caesar_decrypts_with_a_key() {
    let decoded = caesar_with_key("Ijkjsi ymj jfxy bfqq tk ymj hfxyqj", -5);
    assert_plaintext(&decoded, "Defend the east wall of the castle");
    assert_eq!(plaintext_key(&decoded), "21");
    // Shifts are taken mod 26
    assert_eq!(caesar_with_key("Uryyb", 13), caesar_with_key("Uryyb", 39));
    assert_first(&caesar_with_key("Uryyb", 0), "Uryyb");
}

#[test]
fn rot47_decrypts_with_a_key() {
    let decoded = rot47_with_key("%96 \"F:4< qC@H? u@I yF>AD ~G6C %96 {2KJ s@8]", 47);
    assert_plaintext(&decoded, "The Quick Brown Fox Jumps Over The Lazy Dog.");
    assert_eq!(rot47_with_key("abc", 47), rot47_with_key("abc", 47 + 94));
    assert_eq!(rot47_with_key("abc", -47), rot47_with_key("abc", 47));
}

#[test]
fn vigenere_decrypts_with_a_key() {
    let decoded = vigenere_with_key(
        "Lxfopv ef rnhr, fvr prqal hmxz apzqf fpi gg pzqubt",
        "lemon",
    )
    .unwrap();
    assert_plaintext(
        &decoded,
        "Attack at dawn, the enemy will never see us coming",
    );
    assert_eq!(plaintext_key(&decoded), "LEMON");
    for key in ["", "le mon", "l3mon", "lémon"] {
        assert!(
            matches!(
                vigenere_with_key("text", key),
                Err(CipheyError::InvalidKey {
                    decoder: "Vigenere",
                    ..
                })
            ),
            "{key:?}"
        );
    }
}

#[test]
fn vigenere_autokey_decrypts_with_a_key() {
    // Wikipedia's example: too short to crack, but the primer decrypts it
    let decoded = vigenere_autokey_with_key("QNXEPVYTWTWP", "queenly").unwrap();
    assert_first(&decoded, "ATTACKATDAWN");
    assert_eq!(decoded.candidates[0].key.as_deref(), Some("QUEENLY"));
    let decoded = vigenere_autokey_with_key(VIGENERE_AUTOKEY_HELLO, "Hello").unwrap();
    assert_plaintext(
        &decoded,
        "Defend the east wall of the castle at dawn and hold it until the relief column \
         arrives, then fall back to the keep.",
    );
    assert_eq!(plaintext_key(&decoded), "HELLO");
    for key in ["", "que enly", "qu33nly", "quéénly"] {
        assert!(
            matches!(
                vigenere_autokey_with_key("text", key),
                Err(CipheyError::InvalidKey {
                    decoder: "Vigenere Autokey",
                    ..
                })
            ),
            "{key:?}"
        );
    }
}

#[test]
fn beaufort_decrypts_with_a_key() {
    // pycipher 0.5.2 Beaufort('LEMON').encipher('Attack at dawn...'), case and spaces kept
    let decoded = beaufort_with_key(
        "Lltolb et lnpr, thj hricp pwbd ahjix vha sw lxsebh",
        "lemon",
    )
    .unwrap();
    assert_plaintext(
        &decoded,
        "Attack at dawn, the enemy will never see us coming",
    );
    assert_eq!(plaintext_key(&decoded), "LEMON");
    // Its own inverse
    assert_first(
        &beaufort_with_key("Attack at dawn", "LEMON").unwrap(),
        "Lltolb et lnpr",
    );
    for key in ["", "le mon", "l3mon", "lémon"] {
        assert!(
            matches!(
                beaufort_with_key("text", key),
                Err(CipheyError::InvalidKey {
                    decoder: "Beaufort",
                    ..
                })
            ),
            "{key:?}"
        );
    }
}

#[test]
fn affine_decrypts_with_a_key() {
    let decoded = affine_with_key("Jffg jf dmgfs gaf gxtd edsgp", 7, 3).unwrap();
    assert_plaintext(&decoded, "Meet me after the toga party");
    assert_eq!(plaintext_key(&decoded), "a=7, b=3");
    // Taken mod 26
    assert_eq!(
        affine_with_key("Jffg", 7 + 26, 3 + 52).unwrap().candidates[0]
            .key
            .as_deref(),
        Some("a=7, b=3")
    );
    for a in [0, 2, 13, 26, 28] {
        assert!(
            matches!(
                affine_with_key("text", a, 1),
                Err(CipheyError::InvalidKey {
                    decoder: "Affine",
                    ..
                })
            ),
            "a = {a}"
        );
    }
}

#[test]
fn hill_decrypts_with_a_key() {
    let decoded = hill_with_key(
        "Wsrz ws fr avc aql fknvavyyoe pzrgj qhflonvf mwp cjldx dhi kyy, vhi qou wwp f rpjbn.",
        [[3, 3], [2, 5]],
    )
    .unwrap();
    assert_plaintext(
        &decoded,
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
    );
    assert_eq!(plaintext_key(&decoded), "[[3,3],[2,5]]");
    // Wikipedia's 3×3 example, with entries taken mod 26
    let decoded = hill_with_key("POH", [[32, 24, 1], [13, 16, 10], [20, 17, 41]]).unwrap();
    assert_first(&decoded, "ACT");
    assert_eq!(
        decoded.candidates[0].key.as_deref(),
        Some("[[6,24,1],[13,16,10],[20,17,15]]")
    );

    // decode_with takes the key as the cracker reports it, as numbers, or as letters
    for key in [
        "[[3,3],[2,5]]",
        "3 3 2 5",
        "3,3; 2,5",
        "(3, 3), (2, -21)",
        "ddcf",
    ] {
        assert_first(&with_key("hill", "HIAT", key), "HELP");
    }
    assert_first(&with_key("hill", "POH", "GYBNQKURP"), "ACT");

    assert!(key_error("hill", "HIAT", "[[2,4],[1,3]]").contains("isn't invertible mod 26"));
    assert!(key_error("hill", "HIATX", "[[3,3],[2,5]]").contains("the text has 5 letters"));
    for key in ["", "3 3 2", "three", "3 3 2 x", "[[1,2,3],[4,5,6]]"] {
        assert!(
            key_error("hill", "HIAT", key).contains("isn't a key"),
            "{key:?}"
        );
    }
    assert!(matches!(
        hill_with_key("HIAT", [[1]]),
        Err(CipheyError::InvalidKey {
            decoder: "Hill",
            ..
        })
    ));
}

#[test]
fn railfence_decrypts_with_a_key() {
    let decoded = railfence_with_key("eo, cWr cvd eaneeadseefeto irl ", 4, 1).unwrap();
    assert_first(&decoded, "We are discovered, flee at once");
    assert_eq!(
        decoded.candidates[0].key.as_deref(),
        Some("rails=4, offset=1")
    );
    // Offsets are taken mod the zigzag's length
    assert_eq!(
        railfence_with_key("eo, cWr cvd eaneeadseefeto irl ", 4, 7).unwrap(),
        decoded
    );
    for rails in [0, 1, 32] {
        assert!(
            matches!(
                railfence_with_key("eo, cWr cvd eaneeadseefeto irl ", rails, 0),
                Err(CipheyError::InvalidKey {
                    decoder: "railfence",
                    ..
                })
            ),
            "{rails} rails"
        );
    }
}

#[test]
fn xor_single_byte_decrypts_with_a_key() {
    // Base64
    let decoded =
        xor_single_byte_with_key("Z09PXgpHTwpIUwpeQk8KRUZOCkVLQQpeWE9PCkteCkRFRUQ=", 0x2a);
    assert_plaintext(&decoded, "Meet me by the old oak tree at noon");
    assert_eq!(plaintext_key(&decoded), "0x2a");

    // Hex, however short
    assert_first(&xor_single_byte_with_key("4243", 0x20), "bc");

    // Valid Base64 and text: both readings come back, the plaintext first
    let decoded = xor_single_byte_with_key("test", 0x20);
    assert_eq!(decoded.candidates.len(), 2, "{decoded:#?}");
    assert_plaintext(&decoded, "TEST");

    // Bytes that aren't UTF-8 come back as Latin-1
    assert_first(&xor_single_byte_with_key("41", 0x80), "\u{c1}");
}

#[test]
fn xor_repeating_key_decrypts_with_a_key() {
    let decoded = xor_repeating_key_with_key(
        "32111713061f530417520115040b4f52041a174501000c1a1445171a00541e041301451b1545171a00541d0a11060d11010b430204070045141b111c531c0c074b",
        b"secret",
    )
    .unwrap();
    assert_plaintext(
        &decoded,
        "Attack at dawn, and bring the maps of the northern pass with you.",
    );
    assert_eq!(plaintext_key(&decoded), "secret");
    // Keys that aren't text are shown in hex
    assert_eq!(
        xor_repeating_key_with_key("0102", &[0, 0xff])
            .unwrap()
            .candidates[0]
            .key
            .as_deref(),
        Some("0x00ff")
    );
    assert!(matches!(
        xor_repeating_key_with_key("0102", &[]),
        Err(CipheyError::InvalidKey { .. })
    ));
}

#[test]
fn monoalphabetic_substitution_decrypts_with_a_key() {
    let decoded =
        monoalphabetic_substitution_with_key("Itssg vgksr", "qwertyuiopasdfghjklzxcvbnm").unwrap();
    assert_plaintext(&decoded, "Hello world");
    assert_eq!(plaintext_key(&decoded), "QWERTYUIOPASDFGHJKLZXCVBNM");

    // The key the cracker reports, with ? for letters that aren't used, works too
    let text = "Qda ifeozox bzk klv otk z pfkcia rablrao.";
    let decoded = monoalphabetic_substitution_with_key(text, "ZEBRASCDF?HIJKL??OPQTUV?X?").unwrap();
    assert_first(&decoded, "The library can now run a single decoder.");

    let invalid = |text, key| match monoalphabetic_substitution_with_key(text, key) {
        Err(CipheyError::InvalidKey { reason, .. }) => reason,
        other => panic!("{key:?}: {other:?}"),
    };
    assert!(invalid("Itssg", "QWERTY").contains("26 letters"));
    assert!(invalid("Itssg", "QWERTYUIOPASDFGHJKLZXCVBN1").contains("26 letters"));
    assert!(invalid("Itssg", "QWERTYUIOPASDFGHJKLZXCVBNQ").contains("Q is in the key twice"));
    // Nothing decrypts to Z, so M (a cipher letter missing from the key) can't be read
    assert!(monoalphabetic_substitution_with_key("Itssg", "QWERTYUIOPASDFGHJKLZXCVBN?").is_ok());
    assert!(invalid("Mtssg", "QWERTYUIOPASDFGHJKLZXCVBN?").contains("which letter M stands for"));
}

#[test]
fn playfair_decrypts_with_a_key() {
    // Wikipedia's example, with the keyword and with the square
    for key in [
        "playfair example",
        "PLAYFAIREXAMPLE",
        "PLAYFIREXMBCDGHKNOQSTUVWZ",
    ] {
        let decoded = playfair_with_key("BMODZ BXDNA BEKUD MUIXM MOUVI F", key).unwrap();
        assert_first(&decoded, "HIDETHEGOLDINTHETREXESTUMP");
        assert_eq!(
            decoded.candidates[0].key.as_deref(),
            Some("PLAYFIREXMBCDGHKNOQSTUVWZ"),
            "{key:?}"
        );
    }
    assert_eq!(
        with_key("playfair", "BMODZBXDNABEKUDMUIXMMOUVIF", "Playfair Example"),
        playfair_with_key("BMODZBXDNABEKUDMUIXMMOUVIF", "PLAYFAIR EXAMPLE").unwrap()
    );
    // An odd number of letters isn't Playfair ciphertext
    assert!(playfair_with_key("BMODZ", "playfair").unwrap().is_empty());
    for key in ["", "  ", "key1", "café"] {
        assert!(
            key_error("playfair", "BMODZB", key).contains("keyword"),
            "{key:?}"
        );
    }
}

#[test]
fn bifid_decrypts_with_a_key() {
    // pycipher 0.5.2 with the square of CIPHEY and a period of 5
    for key in [
        "CIPHEY, period=5",
        "ciphey 5",
        "Ciphey,5",
        "CIPHEYABDFGKLMNOQRSTUVWXZ, period = 5",
    ] {
        let decoded = with_key("bifid", "YYMZZDCHXZDTATKLQRGZCISUDREN", key);
        assert_first(&decoded, "DEFENDTHEEASTWALLOFTHECASTLE");
    }
    // CyberChef's test: the whole message is one block, and everything but letters stays
    let decoded = with_key(
        "bifid",
        "Wc snpsigdd cpfrrcxnfi hikdnnp dm crc Fcb-Pdeug vueageacc vtyl sa zxm crebzp lyoeuaiwpv.",
        "Schrodinger",
    );
    assert_plaintext(
        &decoded,
        "We recreate conditions similar to the Van-Allen radiation belt in our secure facilities.",
    );
    assert_eq!(plaintext_key(&decoded), "SCHRODINGER");
    // A period longer than the message is the whole message
    assert_eq!(
        bifid_with_key("DQBDAXDQPDQH", "A", Some(100)).unwrap(),
        bifid_with_key("DQBDAXDQPDQH", "A", None).unwrap()
    );
    assert!(bifid_with_key("", "A", None).unwrap().is_empty());
    for key in ["", "5", "CIPHEY, period=0", "k3y", "café"] {
        assert!(
            key_error("bifid", "UAEO", key).contains("keyword"),
            "{key:?}"
        );
    }
}

#[test]
fn trifid_decrypts_with_a_key() {
    for key in [
        "EPSDUCVWYM.ZLKXNBTFGORIJHAQ, period=5",
        "epsducvwym.zlkxnbtfgorijhaq 5",
    ] {
        let decoded = with_key("trifid", "SUEFECPHSEGYYJIXIMFOFOCEJLBSP", key);
        assert_first(&decoded, "DEFENDTHEEASTWALLOFTHECASTLE.");
    }
    // Online tools' examples with the plain alphabet: dCode's, Tools-Chain's and The Algorithms'
    for (ciphertext, key, plaintext) in [
        ("SJLKZT", "A 5", "SECRET"),
        ("BOJN+", "A", "HELLO"),
        ("BOJN.", "A", "HELLO"),
        ("BCDGBQY", "A, period=5", "IAMABOY"),
    ] {
        assert_first(&with_key("trifid", ciphertext, key), plaintext);
    }
    // A period longer than the message is the whole message
    assert_eq!(
        trifid_with_key("BOJN+", "A", Some(100)).unwrap(),
        trifid_with_key("BOJN+", "A", None).unwrap()
    );
    for key in ["", "5", "CIPHEY, period=0", "k3y", "A+B#"] {
        assert!(
            key_error("trifid", "SUEFE", key).contains("keyword"),
            "{key:?}"
        );
    }
}

#[test]
fn nihilist_substitution_decrypts_with_a_key() {
    let dynamite = "37 106 62 36 67 47 86 26 104 53 62 77 27 55 57 66 55 36 54 27";
    for key in [
        "square=ZEBRAS, key=RUSSIAN",
        "zebras russian",
        "ZEBRASCDFGHIKLMNOPQTUVWXY/RUSSIAN",
    ] {
        let decoded = with_key("nihilist", dynamite, key);
        assert_first(&decoded, "DYNAMITEWINTERPALACE");
        let square = decoded.candidates[0].key.as_deref();
        assert!(square.unwrap().starts_with("square=ZEBRAS"), "{key:?}");
    }
    // Too short to crack
    let decoded = nihilist_substitution_with_key("37 06 62", "zebras", "russian").unwrap();
    assert_first(&decoded, "DYN");
    // Numbers that this key can't make, and other text
    for text in ["22 22", "hello"] {
        let decoded = nihilist_substitution_with_key(text, "zebras", "russian").unwrap();
        assert!(decoded.is_empty(), "{text:?}");
    }
    for key in ["", "ZEBRAS", "one two three", "key1 key2", "café key"] {
        assert!(
            key_error("nihilist_substitution", dynamite, key).contains("square"),
            "{key:?}"
        );
    }
}

#[test]
fn four_square_decrypts_with_a_key() {
    // Wikipedia's example: J is a letter of the squares, so Q is the missing one
    let squares = "EXAMPLBCDFGHIJKNORSTUVWYZ KEYWORDABCFGHIJLMNPSTUVXZ";
    for key in [
        "example keyword",
        "EXAMPLE, KEYWORD",
        "Example/Keyword",
        squares,
    ] {
        let decoded = with_key("four-square", "FY GM KY HO BX MF KK KI MD", key);
        assert_first(&decoded, "HELPMEOBIWANKENOBI");
    }
    // Practical Cryptography's example, whose squares have no J
    let decoded = four_square_with_key(
        "tiybfhtizbsy",
        "zgptfoihmuwdrcnykeqaxvsbl",
        "mfnbdcrhsaxyogvituewlqzkp",
    )
    .unwrap();
    assert_eq!(decoded.candidates.len(), 1);
    assert_first(&decoded, "ATTACKATDAWN");
    // An odd number of letters, or both J and Q, isn't four-square ciphertext
    for text in ["FYG", "FYGMJQ"] {
        let decoded = four_square_with_key(text, "example", "keyword").unwrap();
        assert!(decoded.is_empty(), "{text:?}");
    }
    for key in ["", "EXAMPLE", "one two three", "key1 key2", "café keyword"] {
        assert!(
            key_error("four_square", "FYGM", key).contains("keyword"),
            "{key:?}"
        );
    }
}

#[test]
fn fractionated_morse_decrypts_with_a_key() {
    for key in ["ROUNDTABLE", "round table", "ROUNDTABLECFGHIJKMPQSVWXYZ"] {
        let decoded = with_key("fractionated_morse", "ESOAVVLJRSSTRX", key);
        assert_first(&decoded, "DEFEND THE EAST");
    }
    // dCode's examples, with the plain alphabet. The first is filled up with a dot
    for (ciphertext, plaintext) in [("JVLNVGZQODSGY", "DCODE MORSE"), ("ontgci", "MORSE")] {
        let decoded = fractionated_morse_with_key(ciphertext, "A").unwrap();
        assert_first(&decoded, plaintext);
    }
    // `......` isn't Morse code
    let decoded = fractionated_morse_with_key("AAC", "A").unwrap();
    assert_first(&decoded, "?");
    for key in ["", " ", "K3Y", "café"] {
        assert!(
            key_error("fractionated_morse", "ESOAVV", key).contains("keyword"),
            "{key:?}"
        );
    }
}

#[test]
fn two_square_decrypts_with_a_key() {
    // Wikipedia's example, whose squares have a J. Without a layout there is one candidate for
    // each, the right one first
    for (key, candidates) in [
        ("example keyword", 4),
        ("EXAMPLE/KEYWORD", 4),
        ("EXAMPLE KEYWORD, vertical", 1),
        (
            "EXAMPLBCDFGHIJKNORSTUVWYZ KEYWORDABCFGHIJLMNPSTUVXZ Vertical",
            1,
        ),
    ] {
        let decoded = with_key("two-square", "HE DL XW SD JY AN HO TK DG", key);
        assert_first(&decoded, "HELPMEOBIWANKENOBI");
        assert_eq!(decoded.candidates.len(), candidates, "{key:?}");
    }
    // The American Cryptogram Association's example, whose squares have no J
    let aca = "IRRTEHMKGIMEQGRUNMMZSV";
    let decoded = two_square_with_key(aca, "dialogue", "biography").unwrap();
    assert_first(&decoded, "ANOTHERDIGRAPHICSETUPX");
    let key = decoded.candidates[0].key.as_deref();
    assert_eq!(key, Some("DIALOGUE BIOGRAPHY, horizontal"));
    // In the other order
    let reversed: String = aca
        .as_bytes()
        .chunks(2)
        .flat_map(|pair| [pair[1], pair[0]])
        .map(char::from)
        .collect();
    let key = "DIALOGUE BIOGRAPHY, horizontal, pairs reversed";
    assert_first(
        &with_key("two-square", &reversed, key),
        "ANOTHERDIGRAPHICSETUPX",
    );
    // An odd number of letters, or both J and Q
    for text in ["HED", "HEJQ"] {
        let decoded = two_square_with_key(text, "example", "keyword").unwrap();
        assert!(decoded.is_empty(), "{text:?}");
    }
    for key in [
        "",
        "EXAMPLE",
        "one two three",
        "a b vertical horizontal",
        "key1 key2",
    ] {
        assert!(
            key_error("two_square", "HEDL", key).contains("keyword"),
            "{key:?}"
        );
    }
}

// decode_with

#[test]
fn decode_with_knows_names_functions_and_aliases() {
    for name in ["Base64", "base64", "b64", " B-6_4 ", "BASE64"] {
        let decoded = decode_with(name, "aGVsbG8gd29ybGQ=", &DecodeOptions::default()).unwrap();
        assert_eq!(decoded.decoder, "Base64", "{name:?}");
        assert_plaintext(&decoded, "hello world");
    }
    for name in ["Single-byte XOR", "single_byte_xor", "xor_single_byte"] {
        assert_eq!(
            decoder_info(name).unwrap().name,
            "Single-byte XOR",
            "{name:?}"
        );
    }
    assert_eq!(decoder_info("Vigenère").unwrap().name, "Vigenere");
    assert_eq!(decoder_info("rot13").unwrap().name, "caesar");
    assert_eq!(decoder_info("hex").unwrap().name, "Hexadecimal");
    assert_eq!(decoder_info("morse_code").unwrap().name, "Morse Code");
    // Ciphey's name for the symbol substitution decoder, not the monoalphabetic cracker
    assert_eq!(
        decoder_info("simple substitution").unwrap().function,
        "symbol_substitution"
    );

    // The same result as the decoder's function
    assert_eq!(
        decode_with("caesar", "Uryyb jbeyq", &DecodeOptions::default()).unwrap(),
        caesar("Uryyb jbeyq")
    );
}

#[test]
fn decode_with_reports_unknown_decoders_and_keys() {
    assert!(matches!(
        decode_with("base63", "text", &DecodeOptions::default()),
        Err(CipheyError::UnknownDecoder { name }) if name == "base63"
    ));
    assert!(decoder_info("").is_none());
    assert!(matches!(
        decode_with("base64", "text", &DecodeOptions::with_key("13")),
        Err(CipheyError::KeyNotSupported { decoder: "Base64" })
    ));
}

#[test]
fn every_example_of_a_key_is_one() {
    for info in list_decoders() {
        let Some(example) = info.key_example else {
            assert!(!info.accepts_key(), "{}", info.name);
            continue;
        };
        // Letters, in pairs, for every cipher that takes only those
        let decoded = decode_with(info.function, "ABCDEFGH", &DecodeOptions::with_key(example));
        assert!(decoded.is_ok(), "{}: {decoded:?}", info.name);
    }
}

#[test]
fn decode_with_reads_every_key_format() {
    // Caesar and ROT47: whole numbers
    assert_plaintext(&with_key("caesar", "Uryyb jbeyq", "13"), "Hello world");
    assert_plaintext(&with_key("rot13", "Khoor zruog", " -3 "), "Hello world");
    assert!(key_error("caesar", "Uryyb", "thirteen").contains("isn't a whole number"));
    assert_plaintext(&with_key("rot47", "wt{{~ (~#{s", "47"), "HELLO WORLD");

    // Vigenère: letters
    let text = "Lxfopv ef rnhr, fvr prqal hmxz apzqf fpi gg pzqubt";
    assert_plaintext(
        &with_key("vigenere", text, " lemon "),
        "Attack at dawn, the enemy will never see us coming",
    );
    assert!(key_error("vigenere", text, "lemon2").contains("letters"));

    // Vigenère autokey: letters
    assert_first(
        &with_key("autokey", "QNXEPVYTWTWP", " Queenly "),
        "ATTACKATDAWN",
    );
    assert!(key_error("vigenere_autokey", text, "queenly7").contains("letters"));

    // Beaufort: letters
    let text = "Lltolb et lnpr, thj hricp pwbd ahjix vha sw lxsebh";
    assert_plaintext(
        &with_key("beaufort", text, " lemon "),
        "Attack at dawn, the enemy will never see us coming",
    );
    assert!(key_error("Beaufort", text, "lemon2").contains("letters"));

    // Affine: a and b, in order or by name
    let text = "Jffg jf dmgfs gaf gxtd edsgp";
    for key in [
        "a=7, b=3",
        "7,3",
        "7 3",
        "b=3 a=7",
        "(7, 3)",
        "A = 7 ; B = 3",
        "b=3, 7",
    ] {
        assert_plaintext(
            &with_key("affine", text, key),
            "Meet me after the toga party",
        );
    }
    for key in [
        "7", "a=7", "a=7, c=3", "7, 3, 1", "a=7, a=3", "a=x, b=3", "",
    ] {
        assert!(!key_error("affine", text, key).is_empty(), "{key:?}");
    }
    assert!(key_error("affine", text, "a=2, b=3").contains("coprime"));

    // Rail fence: rails, and the offset if it isn't 0
    let text = "eo, cWr cvd eaneeadseefeto irl ";
    for key in ["rails=4, offset=1", "4,1", "4 1", "offset=1 rails=4"] {
        assert_first(
            &with_key("railfence", text, key),
            "We are discovered, flee at once",
        );
    }
    assert_plaintext(
        &with_key("rail_fence", "Hoo!el,Wrdl l", "3"),
        "Hello, World!",
    );
    assert!(key_error("railfence", text, "offset=1").contains("how many rails"));
    assert!(key_error("railfence", text, "1").contains("at least 2 rails"));

    // Single-byte XOR: a number, hex or a character
    let text = "Z09PXgpHTwpIUwpeQk8KRUZOCkVLQQpeWE9PCkteCkRFRUQ=";
    for key in ["0x2a", "0X2A", "42", "*"] {
        assert_plaintext(
            &with_key("xor_single_byte", text, key),
            "Meet me by the old oak tree at noon",
        );
    }
    for key in ["256", "0x100", "**", "0x", ""] {
        assert!(
            key_error("Single-byte XOR", text, key).contains("isn't a byte"),
            "{key:?}"
        );
    }

    // Repeating-key XOR: text, or hex after 0x
    let text = "32111713061f530417520115040b4f52041a174501000c1a1445171a00541e041301451b1545171a00541d0a11060d11010b430204070045141b111c531c0c074b";
    for key in ["secret", "0x736563726574"] {
        assert_plaintext(
            &with_key("xor_repeating_key", text, key),
            "Attack at dawn, and bring the maps of the northern pass with you.",
        );
    }
    for key in ["0x", "0x736"] {
        assert!(
            key_error("xor_repeating_key", text, key).contains("whole bytes"),
            "{key:?}"
        );
    }
    // Not hex after 0x: the key is that text
    assert_eq!(
        with_key("xor_repeating_key", "0102", "0xZZ").candidates[0]
            .key
            .as_deref(),
        Some("0xZZ")
    );

    // Monoalphabetic substitution: 26 letters
    assert_plaintext(
        &with_key("cryptogram", "Itssg vgksr", " QWERTYUIOPASDFGHJKLZXCVBNM "),
        "Hello world",
    );
}

#[test]
fn cracked_keys_decrypt_again() {
    // The key a cracker reports gives the same plaintext with decode_with
    let cases = [
        ("caesar", "Ijkjsi ymj jfxy bfqq tk ymj hfxyqj"),
        ("affine", "Jffg jf dmgfs gaf gxtd edsgp"),
        ("vigenere", VIGENERE_CRYPTII),
        ("vigenere_autokey", VIGENERE_AUTOKEY_HELLO),
        ("beaufort", BEAUFORT_CASTLE),
        ("xor_single_byte", "Z09PXgpHTwpIUwpeQk8KRUZOCkVLQQpeWE9PCkteCkRFRUQ="),
        (
            "xor_repeating_key",
            "32111713061f530417520115040b4f52041a174501000c1a1445171a00541e041301451b1545171a00541d0a11060d11010b430204070045141b111c531c0c074b",
        ),
    ];
    for (decoder, text) in cases {
        let cracked = decode_with(decoder, text, &DecodeOptions::default()).unwrap();
        let plaintext = cracked.plaintext().unwrap_or_else(|| panic!("{decoder}"));
        let decrypted = with_key(decoder, text, plaintext.key.as_deref().unwrap());
        assert_eq!(decrypted.candidates[0].text, plaintext.text, "{decoder}");
        assert_eq!(decrypted.candidates[0].key, plaintext.key, "{decoder}");
    }
}

// What comes back

#[test]
fn decodings_that_are_not_plaintext_come_back_unmarked() {
    let decoded = caesar("xkcd");
    assert_eq!(decoded.candidates.len(), 25, "{decoded:#?}");
    assert!(decoded.plaintext().is_none());
    assert!(decoded.candidates.iter().all(|c| !c.is_plaintext()));
    let rot13 = decoded.candidates.iter().find(|c| c.text == "kxpq");
    let rot13 = rot13.expect("ROT13 is among them");
    assert_eq!(rot13.key.as_deref(), Some("13"));

    // Each with the key that gives it
    for (decoder, text) in [
        (
            "affine",
            "zoybkgpeotgfyzeydtgtcewyzeomipywbsocugtczncpgngzk",
        ),
        ("railfence", "xqzjk vwpfm dhgtl"),
        ("rot47", "xqzjk vwpfm dhgtl"),
    ] {
        let decoded = decode_with(decoder, text, &DecodeOptions::default()).unwrap();
        assert!(decoded.candidates.len() > 1, "{decoder}: {decoded:#?}");
        for candidate in decoded.candidates {
            let decrypted = with_key(decoder, text, candidate.key.as_deref().unwrap());
            let texts = decrypted.candidates.iter().map(|c| &c.text);
            assert!(texts.into_iter().any(|t| *t == candidate.text), "{decoder}");
        }
    }

    // A Base64 decoding that isn't English is still the decoding
    let decoded = base64("AAECAwQFBgc=");
    assert_first(&decoded, "\0\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}");
    assert!(decoded.plaintext().is_none());
}

#[test]
fn text_in_another_format_gives_nothing() {
    for decoded in [
        base64("!!!"),
        hexadecimal("xyz"),
        jwt("hello"),
        gzip("hello"),
        url(""),
    ] {
        assert!(decoded.is_empty(), "{decoded:#?}");
        assert!(decoded.plaintext().is_none());
    }
}

#[test]
fn empty_and_repeated_decodings_are_dropped() {
    let decoder = Decoder::<crate::decoders::caesar_decoder::CaesarDecoder>::new();
    let mut result = CrackResult::new(&decoder, "text".to_string());
    result.unencrypted_text = Some(vec![
        String::new(),
        "one".to_string(),
        "two".to_string(),
        "one".to_string(),
    ]);
    let decoded = Decoded::from_crack_result(result);
    let texts: Vec<&str> = decoded.candidates.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(texts, ["one", "two"]);
    assert_eq!(decoded.decoder, "caesar");
}

#[test]
fn keys_are_shared_out_between_candidates() {
    let decoder = Decoder::<crate::decoders::caesar_decoder::CaesarDecoder>::new();
    let candidate_keys = |key: Option<&str>, count| {
        let mut result = CrackResult::new(&decoder, "text".to_string());
        result.key = key.map(str::to_string);
        let keys = (0..count).map(|index| result.key_of(index, count));
        keys.collect::<Vec<_>>()
    };
    assert_eq!(
        candidate_keys(Some("a=5, b=8"), 1),
        [Some("a=5, b=8".into())]
    );
    assert_eq!(
        candidate_keys(Some("0x01, 0x02"), 2),
        [Some("0x01".into()), Some("0x02".into())]
    );
    assert_eq!(candidate_keys(Some("0x01, 0x02"), 3), [None, None, None]);
    assert_eq!(candidate_keys(None, 2), [None, None]);
    assert!(candidate_keys(Some("key"), 0).is_empty());

    // Keys that have a comma themselves
    let mut result = CrackResult::new(&decoder, "text".to_string());
    let keys = ["a=5, b=8", "a=7, b=3"].map(str::to_string);
    result.candidate_keys = CandidateKeys::Listed(keys.to_vec());
    assert_eq!(result.key_of(1, 2).as_deref(), Some("a=7, b=3"));
}

#[test]
fn accepted_decodings_say_what_they_are() {
    let decoded = hexadecimal("3139322e3136382e302e31");
    let detection = decoded.plaintext().unwrap().detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::LemmeKnow);
    assert_eq!(
        detection.description,
        "Internet Protocol (IP) Address Version 4"
    );
    assert_eq!(detection.confidence, Some(0.7));

    let decoded = base64("aGVsbG8gdGhlcmUgZ2VuZXJhbA==");
    let detection = decoded.plaintext().unwrap().detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::English);
    assert_eq!(detection.description, "Words");

    // Ciphers check at their own sensitivity: Caesar's is the strictest
    let strict =
        Checker::<EnglishChecker>::new().with_sensitivity(gibberish_or_not::Sensitivity::Low);
    let plaintext = caesar("Uryyb jbeyq").plaintext().unwrap().text.clone();
    assert!(strict.check(&plaintext).is_identified);
}

#[test]
fn results_serialize_to_json() {
    let decoded = caesar_with_key("Uryyb jbeyq", 13);
    assert_eq!(
        serde_json::to_value(&decoded).unwrap(),
        serde_json::json!({
            "decoder": "caesar",
            "candidates": [{
                "text": "Hello world",
                "key": "13",
                "detection": {"checker": "english", "description": "Words", "confidence": null},
            }],
        })
    );
    let info = serde_json::to_value(decoder_info("caesar").unwrap()).unwrap();
    assert_eq!(info["name"], "caesar");
    assert_eq!(info["function"], "caesar");
    assert_eq!(info["aliases"], serde_json::json!(["rot13"]));
    assert!(info["key_format"].as_str().unwrap().contains("ROT13"));
}

// Best guesses

#[test]
fn crackers_that_accept_no_key_return_their_best_guesses_if_asked() {
    // Too short for their crackers to be sure of the key
    let cases = [
        (
            "vigenere",
            "ssirrdtuqnmpkvngiuopeipgupgdwro",
            "LEMON",
            "howdespicablyhaveiactedshecried",
        ),
        (
            "beaufort",
            "lteakedzydnluaaikosfhzleldymgsp",
            "SHADOW",
            "howdespicablyhaveiactedshecried",
        ),
        (
            "porta",
            "wgawapkruujhqniqwdovzxnvkruujhqni",
            "CASTLE",
            "itwasayellowcarhesaidbigyellowcar",
        ),
    ];
    let guess = DecodeOptions::default().best_guesses(true);
    for (decoder, ciphertext, key, plaintext) in cases {
        let silent = decode_with(decoder, ciphertext, &DecodeOptions::default()).unwrap();
        assert!(silent.is_empty(), "{silent:?}");
        let decoded = decode_with(decoder, ciphertext, &guess).unwrap();
        assert_eq!(decoded.plaintext(), None, "{decoded:?}");
        assert!(decoded.candidates.len() <= 3, "{decoded:?}");
        let first = &decoded.candidates[0];
        assert_eq!((&*first.text, first.key.as_deref()), (plaintext, Some(key)));
    }

    // Right in most letters: LEMON gives `ihopeineverridicule...`
    let ciphertext = "tladrquskizemymtlthejuemodilmgnogsr";
    let decoded = decode_with("vigenere_autokey", ciphertext, &guess).unwrap();
    assert_eq!(decoded.plaintext(), None);
    assert!((1..=3).contains(&decoded.candidates.len()), "{decoded:?}");
    for candidate in &decoded.candidates {
        let key = candidate.key.as_deref().unwrap();
        assert_first(
            &with_key("vigenere_autokey", ciphertext, key),
            &candidate.text,
        );
    }
}

#[test]
fn best_guesses_dont_replace_an_answer_or_a_format() {
    let guess = DecodeOptions::default().best_guesses(true);
    let default = DecodeOptions::default();
    // Cracked, not encrypted, a pattern that some key turns into any words, and a decoder
    // without a key
    for (decoder, text) in [
        ("beaufort", BEAUFORT_CASTLE),
        ("vigenere", "192.168.0.1"),
        ("vigenere", "XQKZXQKZXQKZXQKZXQKZXQKZXQKZ"),
        ("beaufort", "XQKZXQKZXQKZXQKZXQKZXQKZXQKZ"),
        ("porta", "XQKZXQKZXQKZXQKZXQKZXQKZXQKZ"),
        // THOSEING would make `wantersithoseingwantersi...` of it
        (
            "vigenere_autokey",
            "phblizfophblizfophblizfophblizfophblizfo",
        ),
        ("base64", "!!!"),
    ] {
        assert_eq!(
            decode_with(decoder, text, &guess).unwrap(),
            decode_with(decoder, text, &default).unwrap(),
            "{decoder}"
        );
    }
}
