#[cfg(not(target_family = "wasm"))]
fn main() {
    std::process::exit(ciphey::cli::run(std::env::args_os()));
}

/// The command-line tool needs a terminal, files and threads. On WebAssembly the library
/// is all of Ciphey (docs/wasm.md); this binary only exists so that
/// `cargo build --target wasm32-unknown-unknown` builds.
#[cfg(target_family = "wasm")]
fn main() {
    eprintln!("ciphey: the command-line tool doesn't run on WebAssembly; use the ciphey library");
}
