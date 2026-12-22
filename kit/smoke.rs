// SPDX-License-Identifier: MIT
//! The deterministic little brother of `fuzz/`: runs a parser on mutations of a few inputs for some seconds, in plain
//! `cargo test`. Each parser's crate includes this file in the tests of its `src/fuzz.rs`, which holds the targets
//! both use.
//!
//! A run is a seeded sequence of inputs – the same on every machine, only how far it gets differs. It fails when a
//! parser panics, takes longer than [`SLOW`] over one input or takes sixteen times as long for four times as much, and
//! says which input; the process is ended when a parser does not come back at all. `KERNOID_SMOKE_SECONDS` sets how
//! long a target runs (2), `KERNOID_SMOKE_SEED` the seed.

use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Longer over one input is a hang – in a debug build on a busy machine too.
const SLOW: Duration = Duration::from_secs(8);
/// The size of the inputs that show work growing faster than the input.
const LONG: usize = 64 * 1024;
/// The largest mutated input.
const MUTATED: usize = 8 * 1024;

/// When the input under test began, and it.
type Current = Option<(Instant, Vec<u8>)>;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// A place and a length within `input`.
fn slice(rng: &mut Rng, input: &[u8]) -> (usize, usize) {
    let at = rng.below(input.len() + 1);
    (at, (at + 1 + rng.below(64)).min(input.len()))
}

fn mutate(rng: &mut Rng, corpus: &[&[u8]], tokens: &[&[u8]]) -> Vec<u8> {
    let mut input = corpus[rng.below(corpus.len())].to_vec();
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(input.len() + 1);
        match rng.below(10) {
            0 if at < input.len() => input[at] ^= 1 << rng.below(8),
            1 if at < input.len() => input[at] = [0, 1, 0x7f, 0x80, 0xff, b'\n', b' ', b'0'][rng.below(8)],
            2 => input.insert(at, rng.next() as u8),
            3 => {
                let (from, to) = slice(rng, &input);
                input.drain(from..to.max(from));
            }
            4 => {
                let (from, to) = slice(rng, &input);
                let piece = input[from..to.max(from)].repeat(1 + rng.below(8));
                input.splice(at..at, piece);
            }
            5 => input.truncate(at),
            6 => {
                let other = corpus[rng.below(corpus.len())];
                let (from, to) = slice(rng, other);
                input.splice(at..at, other[from..to.max(from)].iter().copied());
            }
            _ if !tokens.is_empty() => {
                let token = tokens[rng.below(tokens.len())];
                input.splice(at..at, token.repeat(if rng.below(8) == 0 { 40 } else { 1 }));
            }
            _ => {}
        }
    }
    input.truncate(MUTATED);
    input
}

fn show(input: &[u8]) -> String {
    let head = &input[..input.len().min(2048)];
    format!("{} bytes: \"{}\"", input.len(), head.escape_ascii())
}

/// Runs `target` on mutations of `corpus` with `tokens` of its language put in, and on long inputs of one token over and
/// over: alone, and within the first input of the corpus.
pub fn run(corpus: &[&[u8]], tokens: &[&[u8]], target: fn(&[u8])) {
    let setting = |name: &str| std::env::var(name).ok().and_then(|value| value.parse::<u64>().ok());
    let seconds = Duration::from_secs(setting("KERNOID_SMOKE_SECONDS").unwrap_or(2));
    let seed = setting("KERNOID_SMOKE_SEED").unwrap_or(0x6b65_726e);

    // Ends the process when a parser does not come back.
    let current: Arc<Mutex<Current>> = Arc::default();
    let watched = Arc::downgrade(&current);
    std::thread::spawn(move || {
        while let Some(current) = watched.upgrade() {
            if let Ok(running) = current.lock()
                && let Some((since, input)) = running.as_ref()
                && since.elapsed() > SLOW * 6
            {
                eprintln!("the parser does not come back from {}", show(input));
                std::process::abort();
            }
            drop(current);
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let check = |input: Vec<u8>, what: &str| {
        let started = Instant::now();
        *current.lock().unwrap() = Some((started, input.clone()));
        let result = catch_unwind(AssertUnwindSafe(|| target(&input)));
        *current.lock().unwrap() = None;
        if let Err(panic) = result {
            eprintln!("{what}: panicked on {}", show(&input));
            resume_unwind(panic);
        }
        let took = started.elapsed();
        assert!(took < SLOW, "{what}: {took:?} for {}", show(&input));
    };

    for input in corpus {
        check(input.to_vec(), "the corpus");
    }
    // Linear work takes four times as long for four times as much, quadratic work sixteen times.
    let first = corpus[0];
    let time = |input: &[u8]| {
        let started = Instant::now();
        check(input.to_vec(), "one token over and over");
        started.elapsed()
    };
    for token in tokens.iter().filter(|token| !token.is_empty()) {
        for cut in [0, first.len() / 3, first.len() / 2, first.len()] {
            let of = |length: usize| [&first[..cut], &token.repeat(length / token.len()), &first[cut..]].concat();
            let (short, long) = (of(LONG / 4), of(LONG));
            let grows = |short: Duration, long: Duration| long > Duration::from_millis(200) && long > short * 9;
            if grows(time(&short), time(&long)) {
                // Again, in turns and the best of several: other programs may have had the processor. And once more
                // for four times as much, as work up to a bound grows fast at first.
                let longer = of(LONG * 4);
                let (mut short_took, mut long_took, mut longer_took) = (Duration::MAX, Duration::MAX, Duration::MAX);
                for _ in 0..8 {
                    short_took = short_took.min(time(&short));
                    long_took = long_took.min(time(&long));
                    if !grows(short_took, long_took) {
                        break;
                    }
                    longer_took = longer_took.min(time(&longer));
                    if !grows(long_took, longer_took) {
                        break;
                    }
                }
                assert!(
                    !grows(short_took, long_took) || !grows(long_took, longer_took),
                    "work grows faster than the input: {short_took:?} for {} bytes, {long_took:?} for {}",
                    short.len(),
                    show(&long),
                );
            }
        }
    }
    let mut rng = Rng(seed);
    let started = Instant::now();
    let mut round = 0u64;
    while started.elapsed() < seconds {
        let input = mutate(&mut rng, corpus, tokens);
        check(input, &format!("round {round} of seed {seed}"));
        round += 1;
    }
}
