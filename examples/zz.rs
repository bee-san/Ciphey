//! Throwaway: `label<TAB>input` lines on stdin, answers as JSON lines on stdout.
use ciphey::search::{Search, SearchOptions};
use std::io::BufRead;
use std::time::{Duration, Instant};

fn main() {
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Some((label, input)) = line.split_once('\t') else {
            continue;
        };
        let started = Instant::now();
        let options = SearchOptions::default().timeout(Duration::from_secs(8));
        let answer = Search::new(input, options).unwrap().into_answer();
        let path = |steps: &[ciphey::agent::DecodeStep]| {
            let names: Vec<&str> = steps.iter().map(|s| s.decoder.as_str()).collect();
            names.join(" > ")
        };
        let others: Vec<_> = answer
            .alternatives
            .iter()
            .map(|a| serde_json::json!([a.plaintext, path(&a.path)]))
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "label": label, "input": input, "status": answer.status,
                "plaintext": answer.plaintext, "path": path(&answer.path),
                "confidence": answer.confidence, "others": others,
                "secs": started.elapsed().as_secs_f64(),
            })
        );
    }
}
