//! `ciphey::search`, the search a step at a time, on every target: natively by
//! `cargo test`, and on WebAssembly under Node.js by
//!
//! ```text
//! cargo test --target wasm32-unknown-unknown --test search
//! ```
//!
//! A search sets the config every check reads while it runs, so searches with different
//! options mustn't run at the same time. The checks are therefore one test, run in order.

// Under wasm-bindgen-test-runner only tests marked `wasm_bindgen_test` run
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::collections::HashSet;
use std::time::Duration;

use ciphey::agent::{DecodeOutput, DecodeStatus, StoppedBecause};
use ciphey::detection::{CheckerKind, Sensitivity};
use ciphey::search::{Progress, Search, SearchNode, SearchOptions, SearchResult, SearchState};
use ciphey::{
    perform_cracking, perform_cracking_with_report, CipheyError, DecodeOptions, SearchReport,
};

/// Runs a search on `input` to its end, a step of `budget` at a time, and returns it with
/// its progress reports.
fn steps(input: &str, options: SearchOptions, budget: Duration) -> (Search, Vec<Progress>) {
    let mut search = Search::new(input, options).unwrap();
    let mut steps = Vec::new();
    while search.state() == SearchState::Running {
        steps.push(search.step(budget));
        assert!(steps.len() < 100_000, "the search doesn't end");
    }
    (search, steps)
}

/// Long enough for unoptimised builds: WebAssembly's takes over 30 s for some searches on a slow
/// machine
const TIMEOUT_SECS: u32 = 60;

fn options() -> SearchOptions {
    SearchOptions::default().timeout(Duration::from_secs(TIMEOUT_SECS.into()))
}

#[test]
fn search_api() {
    // The cache in ~/.ciphey must not answer for perform_cracking below
    #[cfg(not(target_family = "wasm"))]
    let _ = ciphey::storage::database::DB_PATH.set(None);

    layered_plaintext_is_found_and_the_tree_reported();
    plaintext_input_is_found_in_the_first_step();
    a_format_is_found_despite_the_whitespace_around_it();
    nothing_to_search_is_exhausted();
    text_without_a_plaintext_gets_no_answer();
    a_timeout_is_timed_out();
    each_search_has_its_own_options();
    interleaved_searches_keep_their_own_options();
    a_wordlist_entry_is_plaintext();
    a_decoder_runs_with_a_key();
    top_results_collects_every_plaintext();
    sensitivity_changes_what_the_english_checker_accepts();
    sensitivity_reaches_the_decoders();
    the_substitution_crackers_cache_follows_the_options();
    a_repeated_search_explores_the_same_tree();
    nodes_count_characters_and_their_own_children();
    perform_cracking_after_a_search_uses_its_own_config();
    the_answer_is_what_the_command_prints();
    a_search_that_found_nothing_reports_what_it_did();
    a_rejected_cipher_says_how_near_it_came();
}

fn layered_plaintext_is_found_and_the_tree_reported() {
    let input = "NTA3NjYzNzU3MjZjMjA3NjY2MjA2OTcyNjU2YzIwNzM2ZTY2Njc=";
    let (search, steps) = steps(input, options(), Duration::ZERO);
    assert_eq!(search.state(), SearchState::Found);
    let found = search.result().unwrap();
    assert_eq!(found.plaintext, "Ciphey is very fast");
    let path: Vec<&str> = found.path.iter().map(|step| step.decoder).collect();
    assert_eq!(path, ["Base64", "Hexadecimal", "caesar"]);
    assert_eq!(found.path[2].key.as_deref(), Some("13"));
    assert_eq!(found.path[2].checker, Some(CheckerKind::English));
    assert!(found.path[..2].iter().all(|step| step.checker.is_none()));
    assert_eq!(
        found.detection.as_ref().unwrap().checker,
        CheckerKind::English
    );
    assert!(found.nodes_expanded > 0);
    assert!(found.elapsed <= search.elapsed());

    // A zero budget is one batch of nodes per step, so the tree shows up as it grows,
    // starting with the input, node 0
    assert!(steps.len() > 1, "{} steps", steps.len());
    let expanded: Vec<&SearchNode> = steps.iter().flat_map(|s| &s.expanded).collect();
    let input_node = expanded[0];
    assert_eq!((input_node.id, input_node.parent), (0, None));
    assert_eq!((input_node.depth, input_node.decoder), (0, None));
    assert_eq!(input_node.text, input);
    assert_eq!(input_node.text_chars, input.len());
    assert!(input_node.children > 0);
    // Every node's parent was expanded and reported before it, one level up, and ids are
    // unique
    let mut ids = std::collections::HashSet::new();
    for (i, node) in expanded.iter().enumerate() {
        assert!(ids.insert(node.id), "node {} reported twice", node.id);
        if let Some(parent) = node.parent {
            let parent = expanded[..i]
                .iter()
                .find(|earlier| earlier.id == parent)
                .unwrap_or_else(|| panic!("node {} has no parent before it", node.id));
            assert_eq!(parent.depth + 1, node.depth);
            assert!(node.decoder.is_some());
        }
    }
    let base64 = expanded
        .iter()
        .find(|node| node.depth == 1 && node.decoder == Some("Base64"))
        .expect("the Base64 node is expanded");
    assert_eq!(base64.parent, Some(0));
    // The answer came from the end of the winning branch: Hexadecimal, from Base64
    let winner = found.node_id.expect("decoded from a node");
    let winner = expanded.iter().find(|node| node.id == winner).unwrap();
    assert_eq!(winner.decoder, Some("Hexadecimal"));
    assert_eq!(winner.parent, Some(base64.id));
    // A preview of the text, and its length
    let long = "aGVsbG8gdGhlcmUgZ2VuZXJhbA==".repeat(20);
    let mut short_preview = Search::new(&long, options().preview_chars(10)).unwrap();
    let first = short_preview.step(Duration::ZERO).expanded.remove(0);
    assert_eq!(first.text, long[..10]);
    assert_eq!(first.text_chars, long.len());
    let last = steps.last().unwrap();
    assert_eq!(last.state, SearchState::Found);
    assert_eq!(last.found, search.results());
    assert_eq!(last.nodes_queued, 0);
    assert!(last.nodes_expanded >= expanded.len() && last.depth >= 2);
    assert!(last.nodes_seen > 0);
    // The counters only grow
    for pair in steps.windows(2) {
        assert!(pair[0].nodes_expanded <= pair[1].nodes_expanded);
        assert!(pair[0].elapsed <= pair[1].elapsed);
    }
}

fn plaintext_input_is_found_in_the_first_step() {
    let mut search = Search::new("192.168.0.1", options()).unwrap();
    let progress = search.step(Duration::from_secs(1));
    assert_eq!(progress.state, SearchState::Found);
    assert!(progress.expanded.is_empty());
    let found = &progress.found[0];
    assert_eq!(found.plaintext, "192.168.0.1");
    assert!(found.path.is_empty());
    assert_eq!(found.node_id, None);
    let detection = found.detection.as_ref().unwrap();
    assert_eq!(detection.checker, CheckerKind::LemmeKnow);
    assert_eq!(
        detection.description,
        "Internet Protocol (IP) Address Version 4"
    );
    // Once it is over, a step does nothing
    let again = search.step(Duration::from_secs(1));
    assert_eq!(again.state, SearchState::Found);
    assert!(again.found.is_empty() && again.expanded.is_empty());
}

fn a_format_is_found_despite_the_whitespace_around_it() {
    const IPV4: &str = "Internet Protocol (IP) Address Version 4";
    // Pasted with its line break, this was decoded to `a 3 cry a` (ROT47, then T9)
    for input in ["192.168.0.1\n", "192.168.0.1\r\n", " 192.168.0.1 "] {
        let (search, _) = steps(input, options(), Duration::from_secs(1));
        let found = search.result().unwrap();
        assert_eq!(found.plaintext, input, "the input as it was given");
        assert!(found.path.is_empty(), "{input:?}: {:?}", found.path);
        let detection = found.detection.as_ref().unwrap();
        assert_eq!(detection.checker, CheckerKind::LemmeKnow);
        assert_eq!(detection.description, IPV4);
        assert_eq!(detection.confidence, Some(0.7));
    }
    // What a decoder makes is checked the same way
    let (search, _) = steps(&base64("192.168.0.1\n"), options(), Duration::from_secs(1));
    let found = search.result().unwrap();
    assert_eq!(found.plaintext, "192.168.0.1\n");
    let path: Vec<&str> = found.path.iter().map(|step| step.decoder).collect();
    assert_eq!(path, ["Base64"]);
    assert_eq!(found.detection.as_ref().unwrap().description, IPV4);
}

fn nothing_to_search_is_exhausted() {
    let (search, _) = steps("", options(), Duration::from_secs(1));
    assert_eq!(search.state(), SearchState::Exhausted);
    assert!(search.results().is_empty());
    assert!(Search::new("", options()).unwrap().run().unwrap().is_none());
}

fn text_without_a_plaintext_gets_no_answer() {
    // #1256: each was read as English by one key-fitting decoder, or by Baconian behind ROT47
    for (input, junk) in [
        ("DONKESRPQONFYCDHCFHK", "WRONSOTOWEHAWGHETHEF"),
        ("trand t cte was leaitst versulloums gre", "FLUB"),
        (
            "relomerorl ilorntid uine on rleryourrsatw sthealencliou wied",
            "LONEHEEYER",
        ),
        ("4961120871966029", "496 a us won by"),
    ] {
        let (search, _) = steps(input, options(), Duration::from_secs(1));
        let answer = search.result().map(|found| found.plaintext.clone());
        assert_eq!(answer, None, "{input} used to be {junk}");
    }
}

fn a_timeout_is_timed_out() {
    // Nothing matches this crib. With a crib the search tries every combination of ciphers,
    // so it would go on for much longer than the timeout
    let options = SearchOptions::default()
        .timeout(Duration::from_millis(500))
        .regex("^no such plaintext$")
        .unwrap();
    let (search, steps) = steps("AAAA", options.clone(), Duration::from_millis(50));
    assert_eq!(search.state(), SearchState::TimedOut);
    assert!(
        search.elapsed() < Duration::from_secs(60),
        "{:?}",
        search.elapsed()
    );
    // Short steps: the search was reported on several times before its timeout
    assert!(steps.len() >= 2, "{} steps", steps.len());
    // The error counts whole seconds, rounded up
    assert!(matches!(
        Search::new("AAAA", options).unwrap().run(),
        Err(CipheyError::Timeout { secs: 1 })
    ));
}

fn each_search_has_its_own_options() {
    let input = "aGVsbG8gdGhlcmUgZ2VuZXJhbA==";
    // With a crib only text it matches is plaintext: here the Base64 itself
    let crib = options().regex("^aGVs").unwrap();
    let found = Search::new(input, crib.clone())
        .unwrap()
        .run()
        .unwrap()
        .unwrap();
    assert_eq!(found.plaintext, input);
    assert_eq!(found.detection.unwrap().checker, CheckerKind::Regex);

    // The next search, without it, decodes the Base64, and the one after that, with it,
    // doesn't
    let found = Search::new(input, options())
        .unwrap()
        .run()
        .unwrap()
        .unwrap();
    assert_eq!(found.plaintext, "hello there general");
    let found = Search::new(input, crib).unwrap().run().unwrap().unwrap();
    assert_eq!(found.plaintext, input);
    // The crib search's config is still in place, but detect_plaintext only reads its own
    // options
    let english = ciphey::detect_plaintext(
        "hello there general kenobi",
        &ciphey::DetectOptions::default(),
    );
    assert_eq!(english.unwrap().checker, CheckerKind::English);

    // A crib that doesn't compile
    let mut bad = options();
    bad.regex = Some("(unclosed".to_string());
    assert!(matches!(
        Search::new(input, bad),
        Err(CipheyError::InvalidRegex(_))
    ));
    assert!(SearchOptions::new().regex("(unclosed").is_err());
}

fn interleaved_searches_keep_their_own_options() {
    let input = "aGVsbG8gdGhlcmUgZ2VuZXJhbA==";
    let mut crib = Search::new(input, options().regex("^aGVs").unwrap()).unwrap();
    let mut plain = Search::new(input, options()).unwrap();
    while crib.state() == SearchState::Running || plain.state() == SearchState::Running {
        plain.step(Duration::ZERO);
        crib.step(Duration::ZERO);
    }
    assert_eq!(crib.result().unwrap().plaintext, input);
    assert_eq!(plain.result().unwrap().plaintext, "hello there general");
}

fn a_wordlist_entry_is_plaintext() {
    // Base64 of "qwpzx7", which no other checker accepts
    let input = "cXdweng3";
    let words = HashSet::from(["qwpzx7".to_string()]);
    let (search, _) = steps(input, options().wordlist(words), Duration::ZERO);
    let found = search.result().expect("the wordlist's entry");
    assert_eq!(found.plaintext, "qwpzx7");
    assert_eq!(
        found.detection.as_ref().unwrap().checker,
        CheckerKind::Wordlist
    );
    // One decoder, checked with the same options, and not with another search's
    let decoded = search.run_decoder("base64", input).unwrap();
    assert!(decoded.candidates[0].is_plaintext());
    let plain = Search::new("", options()).unwrap();
    let decoded = plain.run_decoder("base64", input).unwrap();
    assert!(!decoded.candidates[0].is_plaintext());
    assert!(matches!(
        plain.run_decoder("nope", input),
        Err(CipheyError::UnknownDecoder { .. })
    ));
}

fn a_decoder_runs_with_a_key() {
    let search = Search::new("", options()).unwrap();
    let with = |decoder, key: &str| {
        search.run_decoder_with(decoder, "Rijvs uyvjn", &DecodeOptions::with_key(key))
    };
    let decoded = with("vigenere", "key").unwrap();
    assert_eq!(decoded.candidates[0].text, "Hello world");
    assert_eq!(decoded.candidates[0].key.as_deref(), Some("KEY"));
    assert!(matches!(
        with("base64", "key"),
        Err(CipheyError::KeyNotSupported { .. })
    ));
    assert!(matches!(
        with("caesar", "lemon"),
        Err(CipheyError::InvalidKey { .. })
    ));
}

fn top_results_collects_every_plaintext() {
    // The search goes on after each plaintext until the timeout or the end of the tree
    let options = SearchOptions::default()
        .timeout(Duration::from_millis(1500))
        .top_results(true);
    let (search, steps) = steps(
        "aGVsbG8gdGhlcmUgZ2VuZXJhbA==",
        options,
        Duration::from_millis(100),
    );
    assert_eq!(search.state(), SearchState::Found);
    assert_eq!(search.result().unwrap().plaintext, "hello there general");
    let reported: Vec<SearchResult> = steps.into_iter().flat_map(|s| s.found).collect();
    assert_eq!(reported, search.results());
}

fn sensitivity_changes_what_the_english_checker_accepts() {
    // English with typos: only the most lenient sensitivity takes it as it is, with
    // gibberish-or-not 5 and 6 alike
    let typos = "Thsi sentense has meny speling misteaks in it"; // codespell:ignore thsi,sentense,meny,speling,misteaks
    let first_check = |sensitivity| {
        let mut search = Search::new(typos, options().sensitivity(sensitivity)).unwrap();
        search.step(Duration::ZERO).found
    };
    let lenient = first_check(Sensitivity::High);
    assert_eq!(lenient.len(), 1);
    assert!(lenient[0].path.is_empty());
    assert_eq!(
        lenient[0].detection.as_ref().unwrap().checker,
        CheckerKind::English
    );
    assert!(first_check(Sensitivity::Low).is_empty());
    assert!(first_check(Sensitivity::Medium).is_empty());
}

/// The Base64 of `text`.
fn base64(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn sensitivity_reaches_the_decoders() {
    // The Base64 decoder checks its output with Athena at the search's sensitivity: only
    // the most lenient takes the typos for English
    let typos = "Thsi sentense has meny speling misteaks in it"; // codespell:ignore thsi,sentense,meny,speling,misteaks
    let encoded = base64(typos);
    let decoded = |sensitivity| {
        let options = SearchOptions::default()
            .timeout(Duration::from_secs(10))
            .sensitivity(sensitivity);
        matches!(Search::new(&encoded, options).unwrap().run(), Ok(Some(found)) if found.plaintext == typos)
    };
    assert!(decoded(Sensitivity::High));
    assert!(!decoded(Sensitivity::Low));
}

fn the_substitution_crackers_cache_follows_the_options() {
    // The cracker remembers, per letter pattern, whether the checker accepted a key. With
    // a crib it doesn't match, it accepts none, which the next search without the crib
    // mustn't reuse
    let cipher = "Qaxeiw ar pf pvcdopcaq giqkwxcadf cddn. Wdv masi ac ifqkwxcig cizc pfg ac ckair cd \
                  tdkl dvc tepc tpr gdfi cd ac, ceif redtr wdv cei xnpafcizc. Ac lfdtr opfw ifqdgafmr \
                  pfg qnprraqpn qaxeikr, pfg ac liixr nipkfafm fit dfir.";
    let cracked = |options: SearchOptions| match Search::new(cipher, options).unwrap().run() {
        Ok(Some(found)) => {
            found
                .plaintext
                .starts_with("Ciphey is an automatic decryption tool.")
                && found
                    .path
                    .iter()
                    .any(|step| step.decoder == "Monoalphabetic Substitution")
        }
        _ => false,
    };
    assert!(cracked(options()));
    let miss = SearchOptions::default()
        .timeout(Duration::from_secs(3))
        .regex("^NOPE")
        .unwrap();
    if let Ok(Some(found)) = Search::new(cipher, miss).unwrap().run() {
        assert!(found.plaintext.starts_with("NOPE"), "{:?}", found.plaintext);
    }
    assert!(cracked(options()));
}

fn a_repeated_search_explores_the_same_tree() {
    // Like a new `ciphey` process each time: nothing learnt in the first search (decoder
    // statistics, the substitution cracker's cache, Athena's rejections) changes the
    // second. Nor does the number of threads (#1139): the nodes, their numbers and their
    // order are those of a search on one thread, whichever decoder is done first
    let tree = |input: &str| {
        let mut search = Search::new(input, options().timeout(Duration::from_secs(60))).unwrap();
        let mut nodes = Vec::new();
        for _ in 0..60 {
            if search.state() != SearchState::Running {
                break;
            }
            nodes.extend(search.step(Duration::ZERO).expanded);
        }
        nodes
    };
    for input in [
        // More Base64 behind the padding, so it isn't cut off there
        "VGhlIHF1aWNrIGJyb3duIGZveA==XXXX",
        // The benchmark's input whose search ended in a different way from run to run
        "éèêëàâäôöûüçéèêëàâäôöûüçéèêëàâäôöûüçéèêëàâäôöûüç",
    ] {
        let first = with_threads(1, || tree(input));
        assert!(first.len() > 50, "{input}: {} nodes", first.len());
        for threads in [1, 2, 4, 4, 8] {
            let again = with_threads(threads, || tree(input));
            let differs = std::iter::zip(&first, &again).find(|(a, b)| a != b);
            assert_eq!(differs, None, "{input}, {threads} threads");
            assert_eq!(first.len(), again.len(), "{input}, {threads} threads");
        }
    }
}

/// Runs `f` with `threads` threads for the search, natively.
#[cfg(not(target_family = "wasm"))]
fn with_threads<T: Send>(threads: usize, f: impl FnOnce() -> T + Send) -> T {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build();
    pool.unwrap().install(f)
}

/// Runs `f`: WebAssembly has only one thread.
#[cfg(target_family = "wasm")]
fn with_threads<T>(_: usize, f: impl FnOnce() -> T) -> T {
    f()
}

fn nodes_count_characters_and_their_own_children() {
    // Text that isn't ASCII: lengths and previews count characters, not bytes
    // (and nothing in it is a language that the checkers know)
    let input = "Ünïcödé ﬁlé ☃ «quoted» ข้อความ 😀😀";
    let options = options().preview_chars(3);
    let mut search = Search::new(input, options).unwrap();
    let mut expanded = Vec::new();
    while search.state() == SearchState::Running && expanded.len() < 200 {
        expanded.extend(search.step(Duration::ZERO).expanded);
    }
    let root = &expanded[0];
    assert_eq!(root.text, "Ünï");
    assert_eq!(root.text_chars, input.chars().count());
    // Each node counts its own children: those with it as their parent that were
    // reported, at most
    for node in &expanded {
        let reported = expanded
            .iter()
            .filter(|child| child.parent == Some(node.id))
            .count();
        assert!(
            reported <= node.children,
            "node {}: {reported} > {}",
            node.id,
            node.children
        );
    }
    let sum: usize = expanded.iter().map(|node| node.children).sum();
    assert!(
        sum < expanded.len() * 200,
        "children look like the whole batch's"
    );
}

fn perform_cracking_after_a_search_uses_its_own_config() {
    // A search with a crib leaves its config in place; perform_cracking goes back to the
    // global one (here the default, so it decodes the Base64)
    let input = "aGVsbG8gdGhlcmUgZ2VuZXJhbA==";
    Search::new(input, options().regex("^aGVs").unwrap())
        .unwrap()
        .step(Duration::from_secs(5));
    let config = ciphey::config::Config {
        timeout: 30,
        human_checker_on: false,
        api_mode: true,
        ..ciphey::config::Config::default()
    };
    let found = perform_cracking(input, config).unwrap().unwrap();
    assert_eq!(found.text[0], "hello there general");
}

/// `Search::into_answer` gives what `ciphey --json` prints: the same search, step outputs,
/// confidence, alternatives and hash types.
fn the_answer_is_what_the_command_prints() {
    // The config that perform_cracking uses from here on is the one the test before this set
    let printed = |input: &str, timeout: u32| {
        let config = ciphey::config::Config {
            timeout,
            ..ciphey::config::Config::default()
        };
        let mut report = SearchReport::default();
        let found = perform_cracking_with_report(input, config, &mut report);
        DecodeOutput::from_crack(found, timeout)
            .unwrap()
            .or_hash_types(input)
            .or_report(&report, input)
    };
    let without_time = |answer: DecodeOutput| DecodeOutput {
        elapsed_secs: None,
        ..answer
    };
    for (input, status) in [
        (
            "NTA3NjYzNzU3MjZjMjA3NjY2MjA2OTcyNjU2YzIwNzM2ZTY2Njc=",
            DecodeStatus::Decoded,
        ),
        // Already plaintext: no steps
        ("192.168.0.1", DecodeStatus::Decoded),
        ("", DecodeStatus::NotFound),
    ] {
        let search = Search::new(input, options()).unwrap();
        let answer = search.into_answer();
        assert_eq!(answer.status, status, "{input:?}");
        assert_eq!(
            without_time(answer),
            without_time(printed(input, TIMEOUT_SECS)),
            "{input:?}"
        );
    }

    // A search that has been stepped to its end answers the same, and with its own crib
    let crib = || options().regex("^aGVs").unwrap();
    let (search, _) = steps("YUdWc2JHOD0=", crib(), Duration::ZERO);
    let answer = search.into_answer();
    assert_eq!(answer.plaintext.as_deref(), Some("aGVsbG8="));
    assert_eq!(answer.checker.as_deref(), Some("Regex Checker"));
    assert_eq!(
        answer.identified_as.as_deref(),
        Some("Regex matched: ^aGVs")
    );

    // Nothing found: the hash types the input can be
    let options = SearchOptions::new()
        .timeout(Duration::ZERO)
        .regex("no such plaintext")
        .unwrap();
    let answer = Search::new("5f4dcc3b5aa765d61d8327deb882cf99", options)
        .unwrap()
        .into_answer();
    assert_eq!(answer.status, DecodeStatus::TimedOut);
    assert!(answer.hash_candidates.iter().any(|hash| hash.name == "MD5"));
    assert_eq!(answer.stopped_because, Some(StoppedBecause::Timeout));
}

/// An answer without a plaintext says what the search did and what to try next, and one with a
/// plaintext doesn't.
fn a_search_that_found_nothing_reports_what_it_did() {
    let random = "qzxjvkwpfmdhgtlbnrcysa";
    let answer = Search::new(random, options()).unwrap().into_answer();
    assert_eq!(answer.status, DecodeStatus::NotFound);
    assert_eq!(answer.stopped_because, Some(StoppedBecause::SearchFinished));
    assert!(answer.elapsed_secs.is_some());
    assert!(answer.near_misses.is_empty(), "{:?}", answer.near_misses);
    assert!(answer.skipped.unwrap().contains("regex"));
    let steps = &answer.next_steps;
    assert!((1..=3).contains(&steps.len()), "{steps:?}");
    assert!(steps[0].arguments["regex"].is_string(), "{steps:?}");

    // With a crib no pair of ciphers is left out
    let crib = options().regex("no such plaintext").unwrap();
    let answer = Search::new("Uryyb", crib.timeout(Duration::from_secs(1)))
        .unwrap()
        .into_answer();
    assert_eq!(answer.plaintext, None);
    assert_eq!(answer.skipped, None);
    assert!(answer.next_steps.iter().any(|step| step.tool == "decode"));

    let answer = Search::new("aGVsbG8gdGhlcmUgZ2VuZXJhbA==", options()).unwrap();
    let answer = answer.into_answer();
    assert_eq!(answer.status, DecodeStatus::Decoded);
    assert_eq!((answer.stopped_because, answer.elapsed_secs), (None, None));
    assert!(answer.next_steps.is_empty());
}

/// A Beaufort text that the cracker rejects and the search finds nothing for: the report says
/// which key came nearest, so a caller can try it.
fn a_rejected_cipher_says_how_near_it_came() {
    let input = "awnppteelghifoulniqzrbygaf";
    let answer = Search::new(input, options()).unwrap().into_answer();
    assert_eq!(answer.status, DecodeStatus::NotFound);
    let miss = answer
        .near_misses
        .iter()
        .find(|miss| miss.path.iter().any(|step| step.decoder == "Beaufort"))
        .unwrap_or_else(|| panic!("no Beaufort near miss: {:?}", answer.near_misses));
    assert_eq!(miss.text, "lizzysaidhewhatareyoudoing");
    assert_eq!(miss.path.len(), 1);
    assert_eq!(miss.path[0].key.as_deref(), Some("LEMON"));
    assert!(miss.score > 0.2, "{}", miss.score);

    // A short Beaufort text that the cracker rejected before the shared key search solves
    let answer = Search::new("skaugchrnhcgaxtnlacrxjyrqdgwoadm", options())
        .unwrap()
        .into_answer();
    assert_eq!(answer.status, DecodeStatus::Decoded);
    assert_eq!(
        answer.plaintext.as_deref(),
        Some("whatachangeyouhavemadeinyourself")
    );
}
