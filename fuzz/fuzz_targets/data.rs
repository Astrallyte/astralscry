#![no_main]
libfuzzer_sys::fuzz_target!(|b: &[u8]| {
    use astralscry::convert::{Data::*, data};
    for from in [Json, Yaml, Toml] {
        let _ = data(b, from, Json, true);
    }
});
