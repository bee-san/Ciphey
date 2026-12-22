//! End-to-end tests for the Microsoft Script Encoder decoder
//! (<https://github.com/bee-san/Ciphey/issues/948>): the whole search, as the CLI runs it, has to
//! find the script, alone and with another encoding around it or in it.

mod common;

use common::assert_cracked;
use serial_test::serial;

const NAME: &str = "Microsoft Script Encoder";

#[test]
#[serial]
fn scripts_are_cracked() {
    // The issue's example, from CyberChef's tests
    assert_cracked(
        "#@~^RQAAAA==-mD~sX|:/TP{~J:+dYbxL~@!F@*@!+@*@!&@*eEI@#@&@#@&\x7Fjm.raY 214Wv:zms/obI0xEAAA==^#~@",
        "var my_msg = \"Testing <1><2><3>!\";\r\n\r\nWScript.Echo(my_msg);",
        &[NAME],
    );
    // `hello.vbe` in <https://github.com/xeor/test_files>
    assert_cracked(
        "#@~^HgAAAA==\tUm.bwDR21tK~J_+sVKPAGMVNr@#@&MAkAAA==^#~@",
        "WScript.Echo \"Hello world\"\r\n",
        &[NAME],
    );
}

#[test]
#[serial]
fn a_script_in_a_web_page_is_cracked() {
    // The code checker must not take the page for plaintext before it is decoded
    assert_cracked(
        "<script language=\"JScript.Encode\">#@~^FQAAAA==C^+.D`rt+^VK~hKDsNr#IRAcAAA==^#~@</script>",
        "<script language=\"JScript.Encode\">alert(\"hello world\");</script>",
        &[NAME],
    );
}

#[test]
#[serial]
fn a_script_inside_base64_is_cracked() {
    assert_cracked(
        "I0B+XkhnQUFBQT09CVVtLmJ3RFIyMXRLfkpfK3NWS1BBR01WTnJAI0AmTUFrQUFBPT1eI35A",
        "WScript.Echo \"Hello world\"\r\n",
        &["Base64", NAME],
    );
}

#[test]
#[serial]
fn base64_inside_a_script_is_cracked() {
    assert_cracked(
        "#@~^PAAAAA==#Vts&CwFlq1M(MxX8&9E(!\\\\+;$;9\x7FFS^zA7Ns.zqu]K}jAke(a*(!\"\\}Ax{sRQAAA==^#~@",
        "The quick brown fox jumps over the lazy dog",
        &[NAME, "Base64"],
    );
}

#[test]
#[serial]
fn a_script_encoded_twice_is_cracked() {
    // The search only runs a decoder twice in a row if it is in `STACKABLE`
    // (src/searchers/helper_functions.rs)
    assert_cracked(
        "#@~^LgAAAA==:@$U?wbzbbz'{w3K^FvB9Ogj7Mhj\x7Fc.,x3)mzbz'x7:=@$6QwAAA==^#~@",
        "MsgBox \"hello world\"",
        &[NAME, NAME],
    );
}
