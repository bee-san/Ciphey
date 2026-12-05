//! The search algorithm decides what encryptions to do next
//! And also runs the decryption modules
//! Click here to find out more:
//! <https://broadleaf-angora-7db.notion.site/Search-Nodes-Edges-What-should-they-look-like-b74c43ca7ac341a1a5cfdbeb84a7eef0>

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
#[cfg(not(target_family = "wasm"))]
use std::thread;

#[cfg(not(target_family = "wasm"))]
use crossbeam::channel::{bounded, Receiver, Select, TryRecvError};

use crate::checkers::athena::Athena;
use crate::checkers::checker_type::{Check, Checker};
use crate::checkers::CheckerTypes;
use crate::clock::Deadline;
use crate::config::get_config;
use crate::filtration_system::{filter_and_get_decoders, MyResults};
#[cfg(not(target_family = "wasm"))]
use crate::timer;
use crate::{CipheyError, DecoderResult};

/// A search's answer and its alternatives, see [`search_with_alternatives`].
pub type Found = (DecoderResult, Vec<DecoderResult>);

/// The most alternatives a search returns.
pub const MAX_ALTERNATIVES: usize = 5;
/// This module provides access to the A* search algorithm
/// which uses a heuristic to prioritize decoders.
mod astar;
/// This module provides access to the breadth first search
/// which searches for the plaintext.
#[cfg(not(target_family = "wasm"))]
mod bfs;
/// This module contains helper functions used by the A* search algorithm.
mod helper_functions;

pub(crate) use helper_functions::reset_decoder_stats;

/*pub struct Tree <'a> {
    // Wrap in a box because
    // https://doc.rust-lang.org/error-index.html#E0072
    parent: &'a Box<Option<Tree<'a>>>,
    value: String
}*/

/// Performs the search algorithm.
///
/// When we perform the decryptions, we will get a vector of Some<String>
/// We need to loop through these and determine:
/// 1. Did we reach our exit condition?
/// 2. If not, create new nodes out of them and add them to the queue.
///
/// Returns `Ok(None)` if the search space is exhausted, or
/// [`CipheyError::Timeout`] if the timer expires first. In `top_results` mode
/// the search always runs until the timer and returns the first result, if any.
///
/// The search runs on a thread of its own, and a timer thread ends it. WebAssembly has no
/// threads, so there it runs on this thread and stops at the timeout itself, see
/// [`search_until`].
///
/// Returns the answer with the other results the checkers accepted in the step of the
/// search that found it, best first (at most [`MAX_ALTERNATIVES`]). In `top_results` mode
/// there are none: every result goes to the storage instead.
#[cfg(not(target_family = "wasm"))]
pub fn search_with_alternatives(input: String) -> Result<Option<Found>, CipheyError> {
    let config = get_config();
    let timeout = config.timeout;
    let timer = timer::start(timeout);

    let (result_sender, result_recv) = bounded::<Option<DecoderResult>>(1);
    // For stopping the thread
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    // Set before the result is sent, so they are there when the result arrives
    let alternatives = Arc::new(std::sync::Mutex::new(Vec::new()));
    let found_alternatives = Arc::clone(&alternatives);
    // Use A* search algorithm instead of BFS
    let handle = thread::spawn(move || {
        astar::astar_with_alternatives(
            input,
            |result| {
                result_sender
                    .send(result)
                    .expect("Should successfully send the result")
            },
            |others| {
                *found_alternatives
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = others;
            },
            s,
            Deadline::NEVER,
        )
    });

    let result = wait_for_search_result(
        result_recv,
        timer,
        stop,
        handle,
        config.top_results,
        timeout,
    )?;
    let alternatives = std::mem::take(
        &mut *alternatives
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Ok(result.map(|result| {
        let alternatives = alternatives
            .into_iter()
            .filter(|other| other.text != result.text)
            .collect();
        (result, alternatives)
    }))
}

/// Performs the search algorithm on this thread, see [`search_until`]: WebAssembly has no
/// threads for the search and its timer.
///
/// Returns `Ok(None)` if the search space is exhausted, or [`CipheyError::Timeout`] if
/// the timeout passes first. In `top_results` mode the search runs until the timeout or
/// until the search space is exhausted, and returns the first result, if any.
#[cfg(target_family = "wasm")]
pub fn search_with_alternatives(input: String) -> Result<Option<Found>, CipheyError> {
    let config = get_config();
    let deadline = Deadline::after(std::time::Duration::from_secs(u64::from(config.timeout)));
    search_until_with_alternatives(input, deadline, config.timeout, config.top_results)
}

/// Runs the search on this thread until it finds a result, the search space is exhausted or
/// `deadline` passes, which the search checks before each step and before each decoder.
/// This replaces the search thread and the timer thread of native targets, and returns what
/// they do: the first result, `Ok(None)` once the search space is exhausted (and in
/// `top_results` mode when nothing was found), or a [`CipheyError::Timeout`] for `timeout`
/// seconds. `top_results_mode` is the config's `top_results`.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub(crate) fn search_until(
    input: String,
    deadline: Deadline,
    timeout: u32,
    top_results_mode: bool,
) -> Result<Option<DecoderResult>, CipheyError> {
    search_until_with_alternatives(input, deadline, timeout, top_results_mode)
        .map(|found| found.map(|(result, _)| result))
}

/// [`search_until`], with the alternatives [`search_with_alternatives`] returns.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub(crate) fn search_until_with_alternatives(
    input: String,
    deadline: Deadline,
    timeout: u32,
    top_results_mode: bool,
) -> Result<Option<Found>, CipheyError> {
    let mut first_result = None;
    let mut alternatives = Vec::new();
    let mut exhausted = false;
    astar::astar_with_alternatives(
        input,
        |result| match result {
            // In top_results mode the search goes on after a result; keep the first
            Some(result) => {
                first_result.get_or_insert(result);
            }
            None => exhausted = true,
        },
        |others| {
            if alternatives.is_empty() {
                alternatives = others;
            }
        },
        Arc::new(AtomicBool::new(false)),
        deadline,
    );
    match first_result {
        Some(result) => Ok(Some((result, alternatives))),
        None if exhausted || top_results_mode => Ok(None),
        None => Err(CipheyError::Timeout { secs: timeout }),
    }
}

/// Waits for the search thread to send a result or for the timer to expire.
///
/// Split out of [`search_with_alternatives`] so it can be tested with hand-built channels.
#[cfg(not(target_family = "wasm"))]
fn wait_for_search_result(
    result_recv: Receiver<Option<DecoderResult>>,
    timer: Receiver<()>,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
    // In top_results mode, we don't need to return a result immediately
    // as the timer will display all results when it expires
    top_results_mode: bool,
    timeout: u32,
) -> Result<Option<DecoderResult>, CipheyError> {
    // If we're in top_results mode, we'll store the first result to return
    // at the end of the timer
    let mut first_result = None;
    // A channel whose sender is gone is always "ready", so stop waiting on it.
    let mut result_disconnected = false;
    let mut timer_disconnected = false;

    loop {
        match result_recv.try_recv() {
            Ok(res) => {
                log::info!("Found potential plaintext result");
                log::trace!("Result details: {:?}", res);

                // In top_results mode, we store the first result but don't stop the search
                if top_results_mode {
                    if first_result.is_none() {
                        first_result = res;
                    }
                    // Continue searching for more results
                } else {
                    // In normal mode, we stop the search and return the result
                    stop_search(&stop, handle, &result_recv);
                    return Ok(res);
                }
            }
            Err(TryRecvError::Disconnected) => result_disconnected = true,
            Err(TryRecvError::Empty) => {}
        }

        match timer.try_recv() {
            Ok(()) => {
                log::info!("Search timer expired");
                // Wait for the thread to finish to ensure any ongoing human checker interaction completes
                let late_result = stop_search(&stop, handle, &result_recv);

                // In top_results mode, return the first result we found (if any)
                if top_results_mode {
                    return Ok(first_result.or(late_result));
                }

                // A result sent while the search was stopping (for example one the user
                // accepted at the human checker prompt) is still a result.
                return match late_result {
                    Some(res) => Ok(Some(res)),
                    None => Err(CipheyError::Timeout { secs: timeout }),
                };
            }
            Err(TryRecvError::Disconnected) => timer_disconnected = true,
            Err(TryRecvError::Empty) => {}
        }

        // Sleep until one of the channels has something, then check them again in the
        // order above, so a result still wins over a timer that fires at the same time.
        let mut select = Select::new();
        if !result_disconnected {
            select.recv(&result_recv);
        }
        if !timer_disconnected {
            select.recv(&timer);
        }
        if result_disconnected && timer_disconnected {
            // Nothing can arrive any more; poll like before rather than spin.
            std::thread::sleep(std::time::Duration::from_millis(10));
        } else {
            select.ready();
        }
    }
}

/// Tells the search thread to stop, waits for it to finish and returns the first result
/// it sent in the meantime.
///
/// The result channel is drained while waiting. In `top_results` mode the search thread
/// can be blocked sending a result into the bounded channel, so joining it without
/// receiving would deadlock.
#[cfg(not(target_family = "wasm"))]
fn stop_search(
    stop: &AtomicBool,
    handle: thread::JoinHandle<()>,
    result_recv: &Receiver<Option<DecoderResult>>,
) -> Option<DecoderResult> {
    stop.store(true, std::sync::atomic::Ordering::Relaxed);

    let mut late_result = None;
    while !handle.is_finished() {
        if let Ok(Some(res)) = result_recv.recv_timeout(std::time::Duration::from_millis(10)) {
            late_result.get_or_insert(res);
        }
    }
    handle.join().unwrap();

    // Anything sent just before the thread finished is still buffered
    late_result.or_else(|| result_recv.try_iter().flatten().next())
}

/// Performs the decodings by getting all of the decoders
/// and calling `.run` which in turn loops through them and calls
/// `.crack()`.
#[allow(dead_code)]
fn perform_decoding(text: &DecoderResult) -> MyResults {
    let decoders = filter_and_get_decoders(text);
    let athena_checker = Checker::<Athena>::new();
    let checker = CheckerTypes::CheckAthena(athena_checker);
    decoders.run(&text.text[0], checker)
}

/// `count` Base64 letters drawn by a fixed linear congruential generator: a text with
/// no plaintext whose search can't finish in a test's time
#[cfg(test)]
fn random_base64_letters(count: usize) -> String {
    let mut state: u32 = 1;
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                [(state >> 16) as usize % 64] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // https://github.com/bee-san/ciphey/pull/14/files#diff-b8829c7e292562666c7fa5934de7b478c4a5de46d92e42c46215ac4d9ff89db2R37
    // Only used for tests!
    fn exit_condition(input: &str) -> bool {
        // use Athena Checker from checkers module
        // call check(input)
        let athena_checker = Checker::<Athena>::new();
        let checker = CheckerTypes::CheckAthena(athena_checker);
        checker.check(input).is_identified
    }

    #[test]
    fn exit_condition_succeeds() {
        let result = exit_condition("https://www.google.com");
        assert!(result);
    }
    #[test]
    fn exit_condition_fails() {
        let result = exit_condition("vjkrerkdnxhrfjekfdjexk");
        assert!(!result);
    }

    #[test]
    fn perform_decoding_succeeds() {
        let dc = DecoderResult::_new("aHR0cHM6Ly93d3cuZ29vZ2xlLmNvbQ==");
        let result = perform_decoding(&dc);
        assert!(
            result
                ._break_value()
                .expect("expected successful value, none found")
                .success
        );
        //TODO assert that the plaintext is correct by looping over the vector
    }
    #[test]
    fn perform_decoding_succeeds_empty_string() {
        // Some decoders like base64 return even when the string is empty.
        let dc = DecoderResult::_new("");
        let result = perform_decoding(&dc);
        assert!(result._break_value().is_none());
    }

    #[test]
    fn timer_expiry_is_a_timeout_error() {
        let (_result_tx, result_rx) = bounded(1);
        let (timer_tx, timer_rx) = bounded(1);
        timer_tx.send(()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));

        let result = wait_for_search_result(
            result_rx,
            timer_rx,
            Arc::clone(&stop),
            thread::spawn(|| {}),
            false,
            7,
        );

        assert!(matches!(result, Err(CipheyError::Timeout { secs: 7 })));
        assert!(stop.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn exhausted_search_is_ok_none() {
        let (result_tx, result_rx) = bounded(1);
        let (_timer_tx, timer_rx) = bounded(1);
        result_tx.send(None).unwrap();

        let result = wait_for_search_result(
            result_rx,
            timer_rx,
            Arc::default(),
            thread::spawn(|| {}),
            false,
            7,
        );

        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn top_results_mode_returns_first_result_when_timer_expires() {
        let (result_tx, result_rx) = bounded(1);
        let (timer_tx, timer_rx) = bounded(1);
        result_tx.send(Some(DecoderResult::_new("first"))).unwrap();
        timer_tx.send(()).unwrap();

        let result = wait_for_search_result(
            result_rx,
            timer_rx,
            Arc::default(),
            thread::spawn(|| {}),
            true,
            7,
        );

        assert_eq!(result.unwrap().unwrap().text[0], "first");
    }

    /// Runs `wait_for_search_result` on another thread so a deadlock fails the test
    /// instead of hanging it.
    fn wait_with_deadline(
        result_rx: Receiver<Option<DecoderResult>>,
        timer_rx: Receiver<()>,
        handle: thread::JoinHandle<()>,
        top_results_mode: bool,
    ) -> Result<Option<DecoderResult>, CipheyError> {
        let (done_tx, done_rx) = bounded(1);
        thread::spawn(move || {
            let result = wait_for_search_result(
                result_rx,
                timer_rx,
                Arc::default(),
                handle,
                top_results_mode,
                7,
            );
            done_tx.send(result).unwrap();
        });
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("wait_for_search_result deadlocked")
    }

    #[test]
    fn top_results_mode_does_not_deadlock_when_search_is_blocked_sending() {
        // In top_results mode A* sends every result it finds. Once the timer has fired
        // nobody receives any more, so the second send into the bounded(1) channel
        // blocks, and joining the search thread used to hang forever.
        let (result_tx, result_rx) = bounded(1);
        let (timer_tx, timer_rx) = bounded(1);
        timer_tx.send(()).unwrap();
        let search = thread::spawn(move || {
            for i in 0..3 {
                result_tx
                    .send(Some(DecoderResult::_new(&format!("result {i}"))))
                    .unwrap();
            }
        });

        let result = wait_with_deadline(result_rx, timer_rx, search, true);

        assert_eq!(result.unwrap().unwrap().text[0], "result 0");
    }

    #[test]
    fn result_sent_while_stopping_is_returned_instead_of_timeout() {
        // e.g. the user accepted a plaintext at the human checker prompt just as the
        // timer expired
        let (result_tx, result_rx) = bounded(1);
        let (timer_tx, timer_rx) = bounded(1);
        timer_tx.send(()).unwrap();
        let search = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(50));
            result_tx.send(Some(DecoderResult::_new("late"))).unwrap();
        });

        let result = wait_with_deadline(result_rx, timer_rx, search, false);

        assert_eq!(result.unwrap().unwrap().text[0], "late");
    }

    #[test]
    fn search_thread_exiting_without_a_result_waits_for_the_timer() {
        // The search thread dropped its sender without sending anything. The result
        // channel is then always ready, and waiting on it must not spin or end early.
        let (result_tx, result_rx) = bounded::<Option<DecoderResult>>(1);
        drop(result_tx);
        let (timer_tx, timer_rx) = bounded(1);
        let timer = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(50));
            timer_tx.send(()).unwrap();
        });

        let result = wait_with_deadline(result_rx, timer_rx, thread::spawn(|| {}), false);

        assert!(matches!(result, Err(CipheyError::Timeout { secs: 7 })));
        timer.join().unwrap();
    }

    #[test]
    fn result_sent_while_waiting_is_returned() {
        let (result_tx, result_rx) = bounded(1);
        let (_timer_tx, timer_rx) = bounded(1);
        let search = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(30));
            result_tx.send(Some(DecoderResult::_new("found"))).unwrap();
        });

        let result = wait_with_deadline(result_rx, timer_rx, search, false);

        assert_eq!(result.unwrap().unwrap().text[0], "found");
    }

    // `search_until` is how WebAssembly builds search: on the caller's thread, until a
    // deadline. It runs on every target, so these check it natively too.

    #[test]
    fn search_until_returns_the_plaintext() {
        let deadline = Deadline::after(std::time::Duration::from_secs(60));
        let result = search_until("SGVsbG8gV29ybGQ=".to_string(), deadline, 60, false);
        let result = result
            .unwrap()
            .expect("Base64 of Hello World should be decoded");
        assert_eq!(result.text[0], "Hello World");
        assert_eq!(result.path.last().unwrap().decoder, "Base64");
    }

    #[test]
    fn search_until_an_exhausted_search_is_ok_none() {
        let deadline = Deadline::after(std::time::Duration::from_secs(60));
        assert!(matches!(
            search_until(String::new(), deadline, 60, false),
            Ok(None)
        ));
    }

    #[test]
    fn search_until_the_deadline_is_a_timeout_error() {
        // Random Base64 letters have no plaintext, and so many of their readings decode
        // that the search can't try them all by the deadline
        let started = std::time::Instant::now();
        let deadline = Deadline::after(std::time::Duration::from_millis(50));
        let result = search_until(random_base64_letters(2_000), deadline, 7, false);
        assert!(matches!(result, Err(CipheyError::Timeout { secs: 7 })));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the search didn't stop at its deadline"
        );

        // A deadline that has already passed: nothing is searched
        let deadline = Deadline::after(std::time::Duration::ZERO);
        let result = search_until("SGVsbG8gV29ybGQ=".to_string(), deadline, 7, false);
        assert!(matches!(result, Err(CipheyError::Timeout { secs: 7 })));
    }

    #[test]
    fn search_until_in_top_results_mode_ends_without_an_error() {
        // As natively: in top_results mode the search runs until the timeout, and finding
        // nothing by then isn't an error
        let deadline = Deadline::after(std::time::Duration::from_millis(300));
        let result = search_until("AAAA".to_string(), deadline, 7, true);
        assert!(matches!(result, Ok(None)), "{result:?}");
    }
}
