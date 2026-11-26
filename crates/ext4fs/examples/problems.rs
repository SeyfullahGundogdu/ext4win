//! Print fsck-lite problems for images: `cargo run --example problems -- a.img b.img`
fn main() {
    for p in std::env::args().skip(1) {
        let data = std::fs::read(&p).unwrap();
        println!("== {p}");
        match ext4fs::Ext4::open(std::sync::Arc::new(data)) {
            Err(e) => println!("  open: {e}"),
            Ok(fs) => {
                println!("  features: {}", fs.superblock().feature_names().join(" "));
                match fs.check() {
                    Err(e) => println!("  check error: {e}"),
                    Ok(r) => {
                        for x in r.problems.iter().take(6) {
                            println!("  - {x}");
                        }
                        for n in &r.notes {
                            println!("  note: {n}");
                        }
                    }
                }
            }
        }
    }
}
