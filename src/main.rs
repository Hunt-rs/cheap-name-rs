use clap::Parser;
use sha3::{Digest, Keccak256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Selector to use
    #[arg(short, long)]
    selector: String,

    /// Force search for all zeros
    #[arg(long, default_value_t = false)]
    all_zeros: bool,
}

fn permutate(input: &str, parent: String) -> Vec<String> {
    if input.len() == 1 {
        return vec![parent + input];
    }

    let mut permutations = Vec::new();
    for i in 0..input.len() {
        let rest_of_input = format!("{}{}", &input[0..i], &input[i + 1..]);
        let cur_char = &input[i..i + 1];
        permutations.extend(permutate(&rest_of_input, parent.clone() + cur_char));
    }
    permutations
}

fn main() {
    let args = Args::parse();

    if args.selector.is_empty() {
        eprintln!("no selector given");
        std::process::exit(1);
    }

    let sig = args.selector;
    let at_most = [0x00u8, 0x00, 0x00, 0xff];
    let wanted = [0x00u8, 0x00, 0x00, 0x00];
    let started = Instant::now();
    let must_be_zeros = args.all_zeros;

    let t0 = Instant::now();
    println!("generating all the permutations ");

    let all = permutate("abcdefghijk", String::new());
    println!(
        "took {:?} to generate all permutations",
        t0.elapsed()
    );

    let length = all.len();
    let chopped = length / 4;

    println!("kicking off 4 threads");

    let found = Arc::new(AtomicBool::new(false));
    let mut handles = vec![];

    for i in 0..4 {
        println!("range {} {}", i * chopped, i * chopped + chopped);
        let subrange: Vec<String> = all[i * chopped..i * chopped + chopped].to_vec();
        let sig_clone = sig.clone();
        let found_clone = Arc::clone(&found);

        let handle = thread::spawn(move || {
            for a in subrange {
                if found_clone.load(Ordering::Relaxed) {
                    return;
                }

                let combined = format!("{}({})", a, sig_clone);
                let mut hasher = Keccak256::new();
                hasher.update(combined.as_bytes());
                let result = hasher.finalize();
                let b = &result[0..4];

                if b == wanted {
                    println!(
                        "FOUND exactly all zeros after {:?} signature should be {}",
                        started.elapsed(),
                        combined
                    );
                    found_clone.store(true, Ordering::Relaxed);
                    std::process::exit(0);
                }

                if !must_be_zeros && b < &at_most {
                    println!(
                        "this is good enough - can do ctrl-c now use this as your signature {} found after {:?} 0x{}",
                        combined,
                        started.elapsed(),
                        hex::encode(b)
                    );
                }
            }
        });

        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}