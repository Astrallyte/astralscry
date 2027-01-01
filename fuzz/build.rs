fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Otherwise LINK discards the entry point in the static libFuzzer library.
        println!("cargo:rustc-link-arg-bins=/INCLUDE:main");
    }
}
