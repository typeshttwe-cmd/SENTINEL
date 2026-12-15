fn main() {
    // `sqlx::migrate!` embeds these files but cannot watch for new ones.
    println!("cargo:rerun-if-changed=migrations");
}
