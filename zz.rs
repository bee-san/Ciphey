// Throwaway: how often the English checker takes short junk, and how long a check takes
use ciphey::detection::{detect_plaintext, CheckerKind, DetectOptions, Sensitivity};
use std::collections::BTreeMap;
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn main() {
    let sets: [(&str, &str); 7] = [
        ("lower", "abcdefghijklmnopqrstuvwxyz"),
        (
            "freq",
            "eeeeeeeeeeeettttttttaaaaaaaaooooooooiiiiiiinnnnnnnsssssshhhhhhrrrrrrddddlllluuucccmmmwwffggyyppbvk",
        ),
        ("alnum", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
        ("latin1", "àáâãäåçèéêëìíîïñòóôõöùúûüabcdefghiklmnorstu"),
        ("cyrillic", "абвгдежзийклмнопрстуфхцчшщыьэюя"),
        ("kana", "あいうえおかきくけこさしすせそたちつてとなにぬねのはまみむめもやゆよらりるれろわをん"),
        ("han", "的一是不了人我在有他这中大来上国个到说们为子和你地出道也时年得就那要下以生会自着去之过家学对可里"),
    ];
    for (name, sensitivity) in [
        ("Low", Sensitivity::Low),
        ("Medium", Sensitivity::Medium),
        ("High", Sensitivity::High),
    ] {
        let options = DetectOptions::new()
            .checkers([CheckerKind::English])
            .sensitivity(sensitivity);
        for (set, chars) in &sets {
            let chars: Vec<char> = chars.chars().collect();
            for (from, to) in [(3usize, 7usize), (8, 9), (10, 14), (15, 30)] {
                let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (from as u64));
                let texts: Vec<String> = (0..40_000)
                    .map(|_| {
                        let n = from + rng.below(to - from + 1);
                        (0..n).map(|_| chars[rng.below(chars.len())]).collect()
                    })
                    .collect();
                let mut found = 0;
                let mut examples = Vec::new();
                let mut languages: BTreeMap<String, usize> = BTreeMap::new();
                let began = Instant::now();
                for text in &texts {
                    if let Some(d) = detect_plaintext(text, &options) {
                        found += 1;
                        *languages.entry(d.description.to_string()).or_default() += 1;
                        if examples.len() < 4 {
                            examples.push(text.clone());
                        }
                    }
                }
                let ns = began.elapsed().as_nanos() / texts.len() as u128;
                println!(
                    "{name}\t{set}\t{from}-{to}\t{found}\t{:.4}%\t{ns} ns\t{languages:?}\t{examples:?}",
                    found as f64 * 100.0 / texts.len() as f64
                );
            }
        }
    }
}
