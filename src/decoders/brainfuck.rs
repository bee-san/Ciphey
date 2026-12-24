//! What the Brainfuck decoders share: a check that the brackets are in order.
//!
//! `brainfuck-exe` 0.2.4 only compares the numbers of `[` and `]`. A `]` before its `[`
//! makes it look for the partner past the end of the program for ever, and its instruction
//! limit isn't checked in that loop, so the search never ends.

/// Whether the `[` and `]` of a Brainfuck program are balanced and in order: at no point
/// more `]` than `[` before it, and none left open at the end. Any other character is
/// ignored.
pub(crate) fn brackets_balanced_in_order(text: &str) -> bool {
    let mut open: usize = 0;
    for byte in text.bytes() {
        match byte {
            b'[' => open += 1,
            b']' => {
                if open == 0 {
                    return false;
                }
                open -= 1;
            }
            _ => {}
        }
    }
    open == 0
}

#[cfg(test)]
mod tests {
    use super::brackets_balanced_in_order;

    #[test]
    fn balanced_brackets_are_in_order() {
        for text in ["", "[]", "[[]]", "[[][]]", "[] []"] {
            assert!(brackets_balanced_in_order(text), "{text:?}");
        }
    }

    #[test]
    fn closing_before_opening_is_out_of_order() {
        for text in ["][", "[]]", "]", "][[]", "[]][", "[[]]]"] {
            assert!(!brackets_balanced_in_order(text), "{text:?}");
        }
    }

    #[test]
    fn unclosed_brackets_are_out_of_order() {
        for text in ["[", "[[]", "[[][]] [", "[[[]]"] {
            assert!(!brackets_balanced_in_order(text), "{text:?}");
        }
    }

    #[test]
    fn non_bracket_characters_are_ignored() {
        assert!(brackets_balanced_in_order("+>.<-"));
        assert!(brackets_balanced_in_order("no brackets here"));
        assert!(brackets_balanced_in_order("a[b]c"));
        assert!(brackets_balanced_in_order("+[>+<-]."));
        assert!(!brackets_balanced_in_order("a]b[c"));
        assert!(!brackets_balanced_in_order("a[b"));
        assert!(!brackets_balanced_in_order("+[>+<-]]"));
    }
}
