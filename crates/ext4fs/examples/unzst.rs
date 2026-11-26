//! Decompress a .zst test image: `cargo run --example unzst -- in.zst out.img`
use std::io::{Read, Write};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let f = std::fs::File::open(&a[1]).unwrap();
    let mut d = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut v = Vec::new();
    d.read_to_end(&mut v).unwrap();
    std::fs::File::create(&a[2]).unwrap().write_all(&v).unwrap();
}
