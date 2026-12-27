//! Transpositions of text that isn't English: the whole search has to find the plaintext and say
//! which language it is in. The texts were written for these tests and encrypted by other code.

mod common;

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;
use ciphey::CipheyError;
use common::assert_cracked;
use serial_test::serial;

/// Catalan, without accents, spaces and punctuation.
const CATALAN: &str =
    "QUANELSOLESVAPONDREDARRERELESMUNTANYESELSPESCADORSVANTORNARALPORTAMBLESBARQUESPL\
     ENESILESDONESELSESPERAVENALAPLATJA";

/// Catalan, as it is written.
const CATALAN_WITH_SPACES: &str =
    "Quan el sol es va pondre darrere les muntanyes, els pescadors van tornar al por\
     t amb les barques plenes i les dones els esperaven a la platja.";

/// Spanish, without accents, spaces and punctuation.
const SPANISH: &str =
    "CUANDOELSOLSEPUSODETRASDELASMONTANASLOSPESCADORESVOLVIERONALPUERTOCONLASBARCASLL\
     ENASYLASMUJERESLOSESPERABANENLAPLAYA";

/// Spanish, as it is written.
const SPANISH_WITH_SPACES: &str =
    "Cuando el sol se puso detrás de las montañas, los pescadores volvieron al puert\
     o con las barcas llenas y las mujeres los esperaban en la playa.";

#[test]
#[serial]
fn catalan_columnar_transposition_is_cracked() {
    assert_cracked(
        "UOPDENSSSRPBRLLESELNENREALAAAREUNSEEATLVREMYPOTAABSSOSAAAQSAERUEEROLMAPINEVPESDR\
     SNSDNRTSEEDLRLJALOALTECVNOLQEESPNA",
        CATALAN,
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn spanish_columnar_transposition_is_cracked() {
    assert_cracked(
        "ULPTLTOAVRUOALLESALANOSASNPOLNRLCNSESAPOSDDOSSEILOSSSULEEACEEEENLCSEPCBLYJORNYDL\
     OSMAERVATAAAMSPNLASURAASDOOENREAREBA",
        SPANISH,
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn catalan_rail_fence_is_cracked() {
    assert_cracked(
        "QSAERUEEROLMAPINEVPULOVPRDEEMNYSPSOSTRAPABBRSLSLOESSAEALAAELSODARLSTNESCDVNNROTL\
     SQEEEEDSLPRNLAJNENREALAAAREUNSEEAT",
        CATALAN,
        &["railfence"],
    );
}

#[test]
#[serial]
fn spanish_rail_fence_is_cracked() {
    assert_cracked(
        "CEEEENLCSEPCBLYJORNYUOLSPDTDLOTSOSAEVIRLUOOSASLSLUELSEAELAAADSLUORSAMAASEDROVOAE\
     TNARAEAAMRSEPBNALNOSASNPOLNRLCNSESAP",
        SPANISH,
        &["railfence"],
    );
}

#[test]
#[serial]
fn catalan_scytale_is_cracked() {
    assert_cracked(
        "QLSNAEUYSAVRLASUELNSRAAUSVDRLNEPDANPMBENEEEALTAOARRETSEONAOBASESSSVAJNLPEESAESRT\
     RRLRPSDEPEPAEEODRMNLCSOATEQLIOLENL",
        CATALAN,
        &["Route Transposition"],
    );
}

#[test]
#[serial]
fn spanish_scytale_is_cracked() {
    assert_cracked(
        "COLSRLNSEOORPOACELJLPAAAUESOAATLSRLOUCSANAEOENPALEDSSAOCEVNEOBSASRSRELNSPEDMNSAS\
     IARNALSMEEANADOUTEOAPDVELTLRLYUSSBLY",
        SPANISH,
        &["Route Transposition"],
    );
}

#[test]
#[serial]
fn catalan_skip_is_cracked() {
    assert_cracked(
        "QOORSYESNRSSIEPAJLADLASOOPLUEOEEANSRRNEANAMRESLAPULNRMESVATBPLSELASPAENPRROEESNS\
     NTEVEETLDTLBQNDSVLAEDEUSCARAALEERA",
        CATALAN,
        &["Skip"],
    );
}

#[test]
#[serial]
fn spanish_skip_is_cracked() {
    assert_cracked(
        "CLUAMSCVORASYEEALNLDETSOVLCAESSENAEPRSASSRELASJSBPAOODNODLAOBLAEPEYOETANEEEUNCAU\
     OAAUSSSOLAONTSLLRSNADSELAPRIPORNMLRL",
        SPANISH,
        &["Skip"],
    );
}

#[test]
#[serial]
fn catalan_redefence_is_cracked() {
    assert_cracked(
        "AELSODARLSTNESCDVNNROTLSQEEEEDSLPRNLAJQSAERUEEROLMAPINEVPNENREALAAAREUNSEEATULOV\
     PRDEEMNYSPSOSTRAPABBRSLSLOESSAEALA",
        CATALAN,
        &["Redefence"],
    );
}

#[test]
#[serial]
fn spanish_redefence_is_cracked() {
    assert_cracked(
        "ADSLUORSAMAASEDROVOAETNARAEAAMRSEPBNALCEEEENLCSEPCBLYJORNYNOSASNPOLNRLCNSESAPUOL\
     SPDTDLOTSOSAEVIRLUOOSASLSLUELSEAELAA",
        SPANISH,
        &["Redefence"],
    );
}

#[test]
#[serial]
fn catalan_double_transposition_is_cracked() {
    assert_cracked(
        "VNABETEERPPQASLEREMSEOLRSASSURPPNALSRLDPSUVSNADLALEOEOBSADENEENESRSELEAALAONOQLA\
     REOEVSLDMELPATREANYRUSERCTINATNASJ",
        CATALAN,
        &["Double Transposition"],
    );
}

#[test]
#[serial]
fn spanish_double_transposition_is_cracked() {
    assert_cracked(
        "STLSEPESALECREPEPDEDTYBLSEOSEUASUNESMSNMNLNOAJAUAERSYDONSSOLOAONDARSAOLOOLAOOVLU\
     LEAVBRLEARCANPNIAEASSRCLATPLLSASCEAR",
        SPANISH,
        &["Double Transposition"],
    );
}

#[test]
#[serial]
fn catalan_columnar_transposition_with_spaces_is_cracked() {
    assert_cracked(
        "u sodemylc oatlrp   seajnovdrlns dan asue ole p.e  eesa er robbseee a aQlep r ne\
     sst r a sssevlt larret,ponapm enlnsralas na uesavrl eqlidepn a",
        CATALAN_WITH_SPACES,
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn spanish_columnar_transposition_with_spaces_is_cracked() {
    assert_cracked(
        "ue sr os dvr olrlymseb an e sat erlnucsanljlpnaaooped ñocsiarnb ssrsrepC lutemas\
     a elt al  e anlds d salsev eo saaeoe  .alsoáln,pooop ace u saly",
        SPANISH_WITH_SPACES,
        &["Columnar Transposition"],
    );
}

#[test]
#[serial]
fn catalan_rail_fence_in_base64_is_cracked() {
    assert_cracked(
        "UVNBRVJVRUVST0xNQVBJTkVWUFVMT1ZQUkRFRU1OWVNQU09TVFJBUEFCQlJTTFNMT0VTU0FFQUxBQUVM\
     U09EQVJMU1RORVNDRFZOTlJPVExTUUVFRUVEU0xQUk5MQUpORU5SRUFMQUFBUkVVTlNFRUFU",
        CATALAN,
        &["Base64", "railfence"],
    );
}

#[test]
#[serial]
fn spanish_rail_fence_in_base64_is_cracked() {
    assert_cracked(
        "Q0VFRUVOTENTRVBDQkxZSk9STllVT0xTUERURExPVFNPU0FFVklSTFVPT1NBU0xTTFVFTFNFQUVMQUFB\
     RFNMVU9SU0FNQUFTRURST1ZPQUVUTkFSQUVBQU1SU0VQQk5BTE5PU0FTTlBPTE5STENOU0VTQVA=",
        SPANISH,
        &["Base64", "railfence"],
    );
}

/// The letters say Spanish, but no transposition that is tried puts them in order.
#[test]
#[serial]
fn shuffled_spanish_has_no_answer() {
    let _ = DB_PATH.set(None);
    let config = Config {
        timeout: 5,
        ..Config::default()
    };
    let shuffled =
        "JTNOSSPPSBYUMLELOLLDOCTSASAAUOSNLEDPELAVSLCNOLAAULAOLSLSIAAMEEARRSRSDERDOEEAASAN\
     SOYRNBVCERPTNOSEAAEEOANLUASREPSEOLCN";
    // A slow machine runs out of time before the search ends
    let result = perform_cracking(shuffled, config);
    let is_unanswered = matches!(result, Ok(None) | Err(CipheyError::Timeout { .. }));
    assert!(is_unanswered, "{result:?}");
}
