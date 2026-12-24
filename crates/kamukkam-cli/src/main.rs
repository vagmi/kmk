fn main() {
    println!(
        "kamukkam {} (payload format {})",
        env!("CARGO_PKG_VERSION"),
        kamukkam_core::FORMAT
    );
}
