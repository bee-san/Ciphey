use gibberish_or_not::Sensitivity;
use pywhat::Identifier;

use super::{
    checker_type::{Check, Checker},
    crib::{stakes, Crib, Stakes, Weight},
    identify_plaintext, is_blank,
};
use crate::{checkers::checker_result::CheckResult, config::get_config};
use log::trace;
use regex::Regex;
use std::cell::RefCell;
use std::sync::OnceLock;

/// A crib, ready to use.
struct Compiled {
    /// The pattern.
    pattern: String,
    /// Its compiled form.
    regex: Regex,
    /// How likely it is to be found by chance.
    crib: Option<Crib>,
}

impl Compiled {
    /// `pattern`, if it compiles.
    fn new(pattern: &str) -> Option<Compiled> {
        Some(Compiled {
            pattern: pattern.to_string(),
            regex: Regex::new(pattern).ok()?,
            crib: Crib::new(pattern),
        })
    }
}

/// The crib from the config.
static COMPILED_REGEX: OnceLock<Compiled> = OnceLock::new();

thread_local! {
    /// The last crib this thread compiled that isn't [`COMPILED_REGEX`]'s. Searches with
    /// their own options (`ciphey::search`) can each have a crib; each thread compiles a
    /// new one once, and only keeps the last.
    static THREAD_REGEX: RefCell<Option<Compiled>> = const { RefCell::new(None) };
}

/// The Regex Checker checks if the text matches a known Regex pattern.
/// This is the struct for it.
pub struct RegexChecker;

/// Runs `f` with the crib from the config. `None` if there is none.
fn with_crib<T>(f: impl FnOnce(&Compiled) -> T) -> Option<T> {
    let config = get_config();
    // Athena only asks with a crib in the config. Natively, a search with other options on
    // another thread can swap the config in between (see `ciphey::search`): then nothing matches.
    let pattern = config.regex.as_deref()?;
    // The global config can't change once it is set, so its pattern is compiled once.
    // `perform_cracking` and `Search::new` reject a pattern that doesn't compile.
    let cached = COMPILED_REGEX.get_or_init(|| Compiled::new(pattern).unwrap());
    if cached.pattern == pattern {
        return Some(f(cached));
    }
    // A search's own crib
    THREAD_REGEX.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.as_ref().is_none_or(|cached| cached.pattern != pattern) {
            *slot = Some(Compiled::new(pattern)?);
        }
        slot.as_ref().map(f)
    })
}

/// What speaks for `text`, which the crib from the config matched behind these `stakes`. `None` if
/// there is no crib, or nothing is known about how likely it is.
pub(crate) fn weigh(text: &str, stakes: &Stakes) -> Option<Weight> {
    let weigh = |compiled: &Compiled| {
        let crib = compiled.crib.as_ref()?;
        Some(stakes.weigh(crib, &compiled.regex, text))
    };
    with_crib(weigh).flatten()
}

impl Check for Checker<RegexChecker> {
    fn new() -> Self {
        Checker {
            name: "Regex Checker",
            description: "Uses Regex to check for regex matches, useful for finding cribs.",
            link: "https://github.com/rust-lang/regex",
            tags: vec!["crib", "regex"],
            expected_runtime: 0.01,
            popularity: 1.0,
            lemmeknow_config: Identifier::default(),
            sensitivity: Sensitivity::Medium, // Default to Medium sensitivity
            _phantom: std::marker::PhantomData,
        }
    }

    fn check(&self, text: &str) -> CheckResult {
        trace!("Checking {} with regex", text);
        with_crib(|compiled| {
            let mut result = self.check_regex(&compiled.regex, text);
            if let (true, Some(stakes)) = (result.is_identified, stakes()) {
                result.is_identified = self.is_answer(compiled, &stakes, text);
            }
            result
        })
        .unwrap_or_else(|| CheckResult::new(self))
    }

    fn with_sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    fn get_sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

impl Checker<RegexChecker> {
    /// Whether `text`, which the crib matches, is an answer of a search with these `stakes`: chance
    /// is no explanation, or it is plaintext without the crib too. If not, the stakes keep it.
    fn is_answer(&self, compiled: &Compiled, stakes: &Stakes, text: &str) -> bool {
        let Some(crib) = &compiled.crib else {
            return true;
        };
        let is_answer = stakes.weigh(crib, &compiled.regex, text).is_enough()
            || identify_plaintext(text, self.sensitivity)
                .is_some_and(|found| stakes.counts(found.checker_name));
        if !is_answer {
            stakes.weak.lock().unwrap().push(text.to_string());
        }
        is_answer
    }

    /// Checks whether `re` matches `text`, which mustn't be blank: `.*` matches nothing at all
    /// too. [`Check::check`] does this with the crib from the config; [`crate::detection`]
    /// passes its own.
    pub(crate) fn check_regex(&self, re: &Regex, text: &str) -> CheckResult {
        CheckResult {
            is_identified: !is_blank(text) && re.is_match(text),
            text: text.to_string(),
            checker_name: self.name,
            checker_description: self.description,
            description: format!("Regex matched: {re}"),
            link: self.link,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crib_does_not_match_a_blank_text() {
        let checker = Checker::<RegexChecker>::new();
        for pattern in ["", ".*", r"^\s*$", " ", r"(?s)^.*$"] {
            let crib = Regex::new(pattern).unwrap();
            for blank in ["", " ", "\n", " \t\r\n", "\u{a0}\u{3000}"] {
                let result = checker.check_regex(&crib, blank);
                assert!(!result.is_identified, "{pattern:?} {blank:?}");
            }
        }
        let crib = Regex::new(r"\s").unwrap();
        assert!(checker.check_regex(&crib, " x ").is_identified);
    }
}
