//! Standalone control only. Compile directly with rustc -g, outside Cargo tests.
#![forbid(unsafe_code)]
fn main() {
    match std::env::args().nth(1).as_deref() {
        None => (),
        Some("current") => {
            std::hint::black_box(std::thread::current());
        }
        Some("repeat") => {
            for _ in 0..4096 {
                std::hint::black_box(std::thread::current());
            }
        }
        Some("id") => {
            std::hint::black_box(std::thread::current().id());
        }
        Some("workers") => {
            for _ in 0..16 {
                std::thread::spawn(|| {
                    std::hint::black_box(std::thread::current());
                })
                .join()
                .unwrap();
            }
        }
        Some("joined") => {
            std::thread::spawn(|| {
                std::hint::black_box(std::thread::current());
            })
            .join()
            .unwrap();
        }
        _ => std::process::exit(2),
    }
}

#[test]
fn empty_harness() {}
