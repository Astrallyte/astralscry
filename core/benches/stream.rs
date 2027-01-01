use astralscry::scan::*;
use std::{
    hint::black_box,
    io::{Read, Seek, Write},
    time::Instant,
};
fn main() -> astralscry::Result<()> {
    let mut file = tempfile::tempfile()?;
    let mut block = vec![0; 1 << 20];
    let mut x = 1u32;
    for b in &mut block {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    let mib = 128;
    for _ in 0..mib {
        file.write_all(&block)?
    }
    file.flush()?;
    for label in ["hash", "entropy", "strings", "signatures"] {
        file.rewind()?;
        let now = Instant::now();
        let mut reader = Read::by_ref(&mut file);
        match label {
            "hash" => {
                black_box(hash(&mut reader)?);
            }
            "entropy" => {
                black_box(entropy(&mut reader, 65536, 32768, |r| {
                    black_box(r);
                    Ok(())
                })?);
            }
            "strings" => strings(&mut reader, Charset::Ascii, 4, |s| {
                black_box(s);
                Ok(())
            })?,
            _ => signatures(&mut reader, |m| {
                black_box(m);
                Ok(())
            })?,
        }
        println!(
            "{label}: {mib} MiB, {:.2} MiB/s",
            mib as f64 / now.elapsed().as_secs_f64()
        );
    }
    Ok(())
}
