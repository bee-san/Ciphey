//! End-to-end tests for the Double Transposition decoder
//! (<https://github.com/bee-san/Ciphey/issues/1015>): the whole search has to find the
//! plaintext through it.

mod common;

use common::assert_cracked;
use serial_test::serial;

#[test]
#[serial]
fn issue_example_is_cracked() {
    // ZEBRAS and then STRIPE. The issue's 174 characters are taken for plaintext by the
    // checker at Medium sensitivity, so the search never reaches a decoder: the module's
    // test and the library function crack all 174, and this is the first 144 of them.
    assert_cracked(
        "TFANOETSTGIAFOWOIFSOSAFEAIHTTOOYIDPTWMCISTOWSSEIOHIEESETHABSWTLHREESTWFAMWHUTOSEFEARIFTDEIELOGWCSTSPWSLETEOHAIIETWHOIMOTSEIIBTSOESEHEHSFTATNHANC",
        "ITWASTHEBESTOFTIMESITWASTHEWORSTOFTIMESITWASTHEAGEOFWISDOMITWASTHEAGEOFFOOLISHNESSITWASTHEEPOCHOFBELIEFITWASTHEEPOCHOFINCREDULITYITWASTHESEASONO",
        &["Double Transposition"],
    );
}

#[test]
#[serial]
fn corpus_example_is_cracked() {
    // GERMAN and then CIPHER, from benches/data/e2e/corpus-v1.tsv
    assert_cracked(
        "RVCEEERHWETTPAAWANBEVSSBWENNEDEENWNESLRNGCWTELSODWNEFPTSYEOMRPMHEETHRTMRNSYEKASTETIELURTISIHRUWIAAOAGTODAGSHMOLIDOETHNREENLTUACNOIORLNIEYRSFHUTOHUSEWHTUAONDTORISTEATMERHAPDYHEEHOSTOFTNRFRUITTFPEEHDPADDTOEHEYIOSTONEETBNTRBRBEUSESEMAGIETTDOTEHTHCEPEEFKHFTHDA",
        "THEPROFESSORASKEDHERSTUDENTSTOWRITEDOWNEVERYTHINGTHEYCOULDREMEMBERABOUTTHELECTUREMOSTOFTHEMWROTEAFEWLINESABOUTTHEHISTORYOFTHEPRINTINGPRESSBUTONESTUDENTFILLEDTHREEPAGESWITHNOTESONTHEPAPERTHEINKANDTHEMACHINESANDEVENDREWACAREFULDIAGRAMOFHOWTHETYPEWASSETBYHAND",
        &["Double Transposition"],
    );
}

#[test]
#[serial]
fn double_transposition_inside_base64_is_cracked() {
    // base64.b64encode() of the plaintext under KEY and then GARDEN
    assert_cracked(
        "IGhpIGF0c2EgY2QgZyAgZW50aG9laWVtdGdtIGVmYiBNIG0gYWF1ICxyZWxpdG5laGhhdCB0cmtscm55dGduZSB0IGRoLiBvdHBvaGEgZWVpZGhk",
        "Meet me at the old lighthouse after midnight and bring the map, the key and a torch.",
        &["Base64", "Double Transposition"],
    );
}
