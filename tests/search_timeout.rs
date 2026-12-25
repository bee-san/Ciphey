//! A search must end when its timeout is up. `brainfuck-exe` 0.2.4 looks for the partner
//! of a `]` past the end of the program for ever when the brackets are in the wrong order,
//! and its instruction limit is not checked in that loop, so one decoder hung the whole
//! search. These two inputs, run as `ciphey -d -c 5`, used to stay at 100% CPU past 20 s.

use ciphey::config::Config;
use ciphey::perform_cracking;
use ciphey::storage::database::DB_PATH;
use ciphey::CipheyError;
use serial_test::serial;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

/// `-c 5`: the search gives up after 5 seconds.
const TIMEOUT_SECS: u32 = 5;
/// The whole call may take this long. A search without an answer runs to its timeout, and
/// unoptimised builds on a slow runner need a little longer than that; the hang never
/// returns at all.
const LIMIT: Duration = Duration::from_secs(20);

/// Searches `input` with `-d -c 5` on another thread and fails if it hasn't returned
/// within `LIMIT`.
fn search_within(input: &str) {
    let text = input.to_string();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // With no database path every connection is a fresh in-memory database, so an
        // answer cached in ~/.ciphey can't stand in for the search under test.
        let _ = DB_PATH.set(None);
        ciphey::reset_decoder_stats();
        let config = Config {
            timeout: TIMEOUT_SECS,
            human_checker_on: false,
            ..Config::default()
        };
        let _ = tx.send(perform_cracking(&text, config));
    });
    let result = match rx.recv_timeout(LIMIT) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => {
            panic!("the search on {input:?} did not return within {LIMIT:?}")
        }
        Err(RecvTimeoutError::Disconnected) => panic!("the search on {input:?} panicked"),
    };
    // Neither input is a plaintext: the search either runs out its timeout or runs out of
    // things to try. The point is that it ends, not what it finds.
    match result {
        Ok(_) | Err(CipheyError::Timeout { .. }) => {}
        Err(error) => panic!("the search on {input:?} failed: {error}"),
    }
}

#[test]
#[serial]
fn a_search_with_out_of_order_brainfuck_brackets_ends_in_time() {
    // The first has a `]` before its `[`; the second is balanced, but a transposition in
    // the search turns it into `][`.
    for input in [
        "+++++++++++++++++++++]....[.",
        "+++++++++++++++++++++[....].",
    ] {
        search_within(input);
    }
}
