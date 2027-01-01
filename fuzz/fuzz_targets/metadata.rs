#![no_main]
libfuzzer_sys::fuzz_target!(|b: &[u8]| {
    let mut r = std::io::Cursor::new(b);
    let _ = astralscry::formats::metadata(&mut r);
    let _ = astralscry::formats::layout(&mut r);
    let _ = astralscry::formats::strip(&mut r, std::io::sink());
});
