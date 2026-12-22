//! End-to-end tests for the DNA Nucleotide decoder
//! (<https://github.com/bee-san/Ciphey/issues/967>): the whole search, as the CLI runs it, has
//! to find the plaintext through DNA Nucleotide, and the decoder has to leave other decoders'
//! inputs alone.
//!
//! The inputs were made with Python, two bits per nucleotide, and are `A` = 00, `C` = 01,
//! `G` = 10 and `T` = 11 unless a test says otherwise. `tests/ctf_corpus.rs` has one from a CTF.

mod common;

use ciphey::decoders::dna_nucleotide;
use common::assert_cracked;
use serial_test::serial;

const FOX: &str = "The quick brown fox jumps over the lazy dog";

#[test]
#[serial]
fn nucleotides_are_cracked() {
    assert_cracked(
        "CGGACGCCCGTACGTACGTTAGAACTCTCGTTCTAGCGTACGCA",
        "hello world",
        &["DNA Nucleotide"],
    );
}

#[test]
#[serial]
fn another_assignment_is_cracked() {
    // A=11 C=10 G=01 T=00
    assert_cracked(
        "GGGTGCCTGCGGTCTTGATGGAGGGCCGGCTAGCCATCTTGCTCGATCGCAAGAGAGCACTCTTGCGCGCAAGACTTCTTGCCCGAGGGCAGGATTGATATCTTGCAAGAGCGCGGGATCTCTTGAGTGCCTGCGGTCTTGCATGCTGGACCGACGTCTTGCGTGCAAGCGA",
        FOX,
        &["DNA Nucleotide"],
    );
}

#[test]
#[serial]
fn lowercase_rna_in_groups_is_cracked() {
    // 12 bytes, so DNA Codon reads it too, as 16 amino acids
    assert_cracked(
        "cguc cgcc cgcc cuca agaa cgac cuca agaa cgug cguu cguu cgug",
        "meet at noon",
        &["DNA Nucleotide"],
    );
}

#[test]
#[serial]
fn nucleotides_inside_base64_are_cracked() {
    assert_cracked(
        "Q0NDQUNHR0FDR0NDQUdBQUNUQUNDVENDQ0dHQ0NHQVRDR0dUQUdBQUNHQUdDVEFHQ0dUVENUQ1RDR1RHQUdBQUNHQ0dDR1RUQ1RHQUFHQUFDR0dHQ1RDQ0NHVENDVEFBQ1RBVEFHQUFDR1RUQ1RDR0NHQ0NDVEFHQUdBQUNUQ0FDR0dBQ0dDQ0FHQUFDR1RBQ0dBQ0NUR0dDVEdDQUdBQUNHQ0FDR1RUQ0dDVA==",
        FOX,
        &["Base64", "DNA Nucleotide"],
    );
}

#[test]
#[serial]
fn base64_inside_nucleotides_is_cracked() {
    assert_cracked(
        "CCCGCACTCGGACGTACAGCCAGACACGATACCGACCCCTCATGCTAGCAGCCACTCAGGCTGCCGAGATATCGCACTCCCAGCCACTCCGGCTCGCGCCCAATCAAGCTACCGCACCCTATACCTCTCGATCTGCCAAGCTCGCGCACGTCCCCGCTGCCAGCCAGACCAGCGTTCCGGCCATCAAGCTATCCGCCCGACTAAATCCCAGCCACTCCAGCTCGCCGGCTCTATTCATTC",
        FOX,
        &["DNA Nucleotide", "Base64"],
    );
}

#[test]
#[serial]
fn zlib_inside_nucleotides_is_cracked() {
    assert_cracked(
        "CTGATCGGAAGTTAGCCAGACCCCAGGAAGTATATCCATATATGCCCGCAGAAGGGTAGGAGTTTATTCCATCAGATAGTGGTTCCAATAGAAGGGTATCAGTCAGGACCCGTAGAAGTTCAGTAGTCCCAGAGGAAAACCAGGTGCTAGCACCCGCCCCAGGGGGCATGCAGGCTAAATAAAACCGTTCTAAATTTCGG",
        FOX,
        &["DNA Nucleotide", "Zlib"],
    );
}

#[test]
fn only_its_own_benchmark_inputs_are_decoded() {
    let fixtures = include_str!("../benches/data/decoders.toml");
    let fixtures: toml::Table = fixtures.parse().unwrap();
    for case in fixtures["case"].as_array().unwrap() {
        let decoded = dna_nucleotide(case["input"].as_str().unwrap());
        if case["decoder"].as_str() == Some("DNA Nucleotide") {
            let plaintext = &decoded.plaintext().unwrap().text;
            assert_eq!(plaintext, case["expected"].as_str().unwrap());
        } else {
            assert!(decoded.is_empty(), "{case}");
        }
    }
}
