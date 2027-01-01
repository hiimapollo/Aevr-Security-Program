//! Standalone control only. Compile directly with rustc -g, outside Cargo tests.
#![forbid(unsafe_code)]
fn main() {
    match std::env::args().nth(1).as_deref() {
        None => (),
        Some("current") => {
            std::hint::black_box(std::thread::current());
        }
        _ => std::process::exit(2),
    }
}
