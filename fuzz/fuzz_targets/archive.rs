#![no_main]
libfuzzer_sys::fuzz_target!(|b: &[u8]| {
    let _ = astralscry::formats::archive(&mut std::io::Cursor::new(b));
});
