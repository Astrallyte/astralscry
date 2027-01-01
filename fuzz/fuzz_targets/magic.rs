#![no_main]
libfuzzer_sys::fuzz_target!(|b: &[u8]| {
    let _ = astralscry::scan::identify(b);
    let _ = astralscry::scan::signatures(b, |_| Ok(()));
});
