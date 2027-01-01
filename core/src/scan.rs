//! Streaming primitives. Callbacks can stop scans by returning an error.
use crate::{Error, Result, bounded, invalid};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, Serialize)]
pub struct Hashes {
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub blake3: String,
    pub crc32: String,
}
fn chunks(mut r: impl Read, mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut b = vec![0; 65536];
    loop {
        let n = r.read(&mut b)?;
        if n == 0 {
            return Ok(());
        }
        f(&b[..n])?;
    }
}
/// ```
/// assert_eq!(astralscry::scan::hash(&b"abc"[..])?.crc32,"352441c2");
/// # Ok::<(),astralscry::Error>(())
/// ```
pub fn hash(r: impl Read) -> Result<Hashes> {
    let (mut md, mut a, mut b, mut c, mut d, mut e) = (
        md5::Md5::new(),
        sha1::Sha1::new(),
        Sha256::new(),
        Sha512::new(),
        blake3::Hasher::new(),
        crc32fast::Hasher::new(),
    );
    let mut size = 0;
    chunks(r, |x| {
        size += x.len() as u64;
        md.update(x);
        a.update(x);
        b.update(x);
        c.update(x);
        d.update(x);
        e.update(x);
        Ok(())
    })?;
    Ok(Hashes {
        size,
        md5: HEXLOWER.encode(&md.finalize()),
        sha1: HEXLOWER.encode(&a.finalize()),
        sha256: HEXLOWER.encode(&b.finalize()),
        sha512: HEXLOWER.encode(&c.finalize()),
        blake3: d.finalize().to_hex().to_string(),
        crc32: format!("{:08x}", e.finalize()),
    })
}
impl Hashes {
    pub fn verify(&self, expected: &str) -> Result<bool> {
        let (alg, v) = expected
            .trim()
            .split_once(':')
            .unwrap_or(("", expected.trim()));
        if !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("hex checksum"));
        }
        let mut found = false;
        for (name, actual) in [
            ("md5", &self.md5),
            ("sha1", &self.sha1),
            ("sha256", &self.sha256),
            ("sha512", &self.sha512),
            ("blake3", &self.blake3),
            ("crc32", &self.crc32),
        ] {
            if (alg.is_empty() || name.eq_ignore_ascii_case(alg)) && actual.len() == v.len() {
                found = true;
                if actual.eq_ignore_ascii_case(v) {
                    return Ok(true);
                }
            }
        }
        if !found {
            return Err(invalid("checksum algorithm or length"));
        }
        Ok(false)
    }
}
/// Resolve a bare checksum or one named entry without following manifest paths.
pub fn expected(r: impl Read, name: &str) -> Result<String> {
    let s = String::from_utf8(bounded(r, 4 << 20)?).map_err(invalid)?;
    let mut result = None;
    for line in s
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (value, file) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if file.is_empty() || file.trim_start().trim_start_matches('*') == name {
            if result.replace(value.to_owned()).is_some() {
                return Err(invalid("ambiguous manifest"));
            }
        }
    }
    result.ok_or_else(|| invalid("no matching checksum"))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Pdf,
    Zip,
    Gzip,
    Xz,
    Zstd,
    SevenZip,
    Tar,
    Elf,
    Pe,
    Sqlite,
    Flac,
    Mp3,
    Mp4,
    Wav,
    Webp,
    Ogg,
    Bmp,
    Tiff,
    Ole,
    Unknown,
}
use Kind::*;
const MAGIC: &[(Kind, &[u8], usize)] = &[
    (Png, b"\x89PNG\r\n\x1a\n", 0),
    (Jpeg, b"\xff\xd8\xff", 0),
    (Gif, b"GIF87a", 0),
    (Gif, b"GIF89a", 0),
    (Pdf, b"%PDF-", 0),
    (Zip, b"PK\x03\x04", 0),
    (Zip, b"PK\x05\x06", 0),
    (Gzip, b"\x1f\x8b\x08", 0),
    (Xz, b"\xfd7zXZ\0", 0),
    (Zstd, b"\x28\xb5\x2f\xfd", 0),
    (SevenZip, b"7z\xbc\xaf\x27\x1c", 0),
    (Tar, b"ustar", 257),
    (Elf, b"\x7fELF", 0),
    (Pe, b"MZ", 0),
    (Sqlite, b"SQLite format 3\0", 0),
    (Flac, b"fLaC", 0),
    (Mp3, b"ID3", 0),
    (Mp4, b"ftyp", 4),
    (Wav, b"WAVE", 8),
    (Webp, b"WEBP", 8),
    (Ogg, b"OggS", 0),
    (Bmp, b"BM", 0),
    (Tiff, b"II*\0", 0),
    (Tiff, b"MM\0*", 0),
    (Ole, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0),
];
#[derive(Debug, Serialize)]
pub struct Signature {
    pub kind: Kind,
    pub offset: u64,
    pub evidence_offset: u64,
    pub confidence: u8,
    pub magic: String,
}
fn signature((kind, bytes, delta): (Kind, &[u8], usize), offset: u64) -> Signature {
    Signature {
        kind,
        offset,
        evidence_offset: offset + delta as u64,
        confidence: match bytes.len() {
            0 => 0,
            1..=2 => 50,
            3 => 75,
            4..=5 => 90,
            _ => 98,
        },
        magic: HEXLOWER.encode(bytes),
    }
}
pub fn identify(b: &[u8]) -> Signature {
    let m = MAGIC.iter().copied().find(|&(k, s, i)| {
        b.get(i..).is_some_and(|v| v.starts_with(s))
            && (!matches!(k, Wav | Webp) || b.starts_with(b"RIFF"))
    });
    signature(m.unwrap_or((Unknown, b"", 0)), 0)
}
pub fn signatures(r: impl Read, mut emit: impl FnMut(Signature) -> Result<()>) -> Result<()> {
    let ac = aho_corasick::AhoCorasick::new(MAGIC.iter().map(|m| m.1)).map_err(invalid)?;
    let mut buf = Vec::with_capacity(66000);
    let mut pos = 0u64;
    chunks(r, |b| {
        let old = buf.len();
        buf.extend_from_slice(b);
        for m in ac.find_overlapping_iter(&buf) {
            if m.end() <= old {
                continue;
            }
            let spec = MAGIC[m.pattern().as_usize()];
            if let Some(start) = m.start().checked_sub(spec.2) {
                let off = pos + start as u64;
                if off != 0 && (!matches!(spec.0, Wav | Webp) || buf[start..].starts_with(b"RIFF"))
                {
                    emit(signature(spec, off))?
                }
            }
        }
        let skip = buf.len().saturating_sub(272);
        buf.drain(..skip);
        pos += skip as u64;
        Ok(())
    })
}
#[derive(Debug, Serialize)]
pub struct Row {
    pub offset: u64,
    pub hex: String,
    pub ascii: String,
}
pub fn preview(r: &mut (impl Read + Seek), offset: u64, len: usize) -> Result<Vec<Row>> {
    if len > 65536 {
        return Err(Error::Limit("preview 65536"));
    }
    r.seek(SeekFrom::Start(offset))?;
    let mut b = Vec::new();
    r.take(len as u64).read_to_end(&mut b)?;
    Ok(b.chunks(16)
        .enumerate()
        .map(|(i, x)| Row {
            offset: offset + 16 * i as u64,
            hex: x
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            ascii: x
                .iter()
                .map(|&v| {
                    if (32..127).contains(&v) {
                        v as char
                    } else {
                        '.'
                    }
                })
                .collect(),
        })
        .collect())
}
#[derive(Debug, Serialize)]
pub struct Region {
    pub offset: u64,
    pub length: u64,
    pub bits_per_byte: f64,
}
fn region(count: &[u64; 256], end: u64, length: u64) -> Region {
    let h = count
        .iter()
        .filter(|&&c| c != 0)
        .map(|&c| {
            let p = c as f64 / length as f64;
            -p * p.log2()
        })
        .sum::<f64>();
    Region {
        offset: end - length,
        length,
        bits_per_byte: (h * 1e10).round() / 1e10,
    }
}
pub fn entropy(
    r: impl Read,
    window: usize,
    step: usize,
    mut emit: impl FnMut(Region) -> Result<()>,
) -> Result<Region> {
    if !(1..=16777216).contains(&window) || step == 0 || step > window {
        return Err(invalid("require 1 <= step <= window <= 16777216"));
    }
    let mut ring = vec![0; window];
    let (mut all, mut local, mut n, mut i, mut next) =
        ([0u64; 256], [0u64; 256], 0u64, 0, window as u64);
    chunks(r, |b| {
        for &x in b {
            if n >= window as u64 {
                local[ring[i] as usize] -= 1
            }
            ring[i] = x;
            i += 1;
            if i == window {
                i = 0
            }
            local[x as usize] += 1;
            all[x as usize] += 1;
            n += 1;
            if n == next {
                emit(region(&local, n, window as u64))?;
                next += step as u64
            }
        }
        Ok(())
    })?;
    if n > 0 && n < window as u64 {
        emit(region(&all, n, n))?
    }
    Ok(region(&all, n, n))
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Charset {
    Ascii,
    Utf8,
    Utf16le,
    Utf16be,
}
#[derive(Debug, Serialize)]
pub struct TextRun<'a> {
    pub offset: u64,
    pub encoding: Charset,
    pub text: &'a str,
    pub continuation: bool,
}
/// Emit long runs in bounded pieces, including the final short continuation.
pub fn strings(
    r: impl Read,
    encoding: Charset,
    min: usize,
    mut emit: impl FnMut(TextRun<'_>) -> Result<()>,
) -> Result<()> {
    if !(1..=65536).contains(&min) {
        return Err(invalid("min must be 1..65536"));
    }
    let mut text = String::new();
    let (mut start, mut count, mut cont) = (0, 0, false);
    let mut push = |ch: Option<char>, at: u64| -> Result<()> {
        let good = ch.filter(|c| !c.is_control() && *c != '\u{feff}');
        if let Some(c) = good {
            if count == 0 {
                start = at
            }
            text.push(c);
            count += 1;
            if count < 65536 {
                return Ok(());
            }
        }
        if count >= min || (cont && count > 0) {
            emit(TextRun {
                offset: start,
                encoding,
                text: &text,
                continuation: cont,
            })?
        }
        text.clear();
        count = 0;
        cont = good.is_some();
        Ok(())
    };
    let mut pos = 0;
    let mut pending = [0; 4];
    let mut used = 0;
    let mut high = None;
    chunks(r, |b| {
        for &v in b {
            let at = pos;
            pos += 1;
            match encoding {
                Charset::Ascii => push(v.is_ascii().then_some(v as char), at)?,
                Charset::Utf8 => {
                    if used > 0 && v & 192 != 128 {
                        push(None, at)?;
                        used = 0
                    }
                    pending[used] = v;
                    used += 1;
                    match std::str::from_utf8(&pending[..used]) {
                        Ok(s) => {
                            push(s.chars().next(), pos - used as u64)?;
                            used = 0
                        }
                        Err(e) if e.error_len().is_some() || used == 4 => {
                            push(None, at)?;
                            used = 0
                        }
                        _ => {}
                    }
                }
                Charset::Utf16le | Charset::Utf16be => {
                    if used == 0 {
                        pending[0] = v;
                        used = 1;
                        continue;
                    }
                    used = 0;
                    let bytes = [pending[0], v];
                    let u = if encoding == Charset::Utf16le {
                        u16::from_le_bytes(bytes)
                    } else {
                        u16::from_be_bytes(bytes)
                    };
                    if let Some(h) = high.take() {
                        if (0xdc00..=0xdfff).contains(&u) {
                            push(
                                char::from_u32(
                                    65536u32 + ((h - 0xd800u32) << 10) + u32::from(u - 0xdc00),
                                ),
                                pos - 4,
                            )?;
                            continue;
                        }
                        push(None, at)?
                    }
                    if (0xd800..=0xdbff).contains(&u) {
                        high = Some(u32::from(u))
                    } else {
                        push(char::from_u32(u.into()), at - 1)?
                    }
                }
            }
        }
        Ok(())
    })?;
    push(None, pos)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checksums() {
        let h = hash(&b"abc"[..]).unwrap();
        for v in [
            "900150983cd24fb0d6963f7d28e17f72",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            "crc32:352441c2",
        ] {
            assert!(h.verify(v).unwrap())
        }
        assert_eq!(expected(&b"abc *x\ndef  y"[..], "y").unwrap(), "def");
        assert!(h.verify("bad").is_err())
    }
    #[test]
    fn cross_chunk() {
        let mut b = vec![0; 65534];
        b.extend(b"%PDF-1.7");
        let mut n = 0;
        signatures(&b[..], |s| {
            assert_eq!(s.offset, 65534);
            n += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(identify(&b[65534..]).kind, Pdf);
        assert_eq!(
            preview(&mut std::io::Cursor::new(b), 65534, 3).unwrap()[0].ascii,
            "%PD"
        )
    }
    #[test]
    fn windows() {
        let mut v = vec![];
        let h = entropy(&b"aabb"[..], 2, 1, |r| {
            v.push(r.bits_per_byte);
            Ok(())
        })
        .unwrap();
        assert_eq!(v, [0., 1., 0.]);
        assert_eq!(h.bits_per_byte, 1.)
    }
    #[test]
    fn unicode() {
        for (c, b, s) in [
            (Charset::Utf8, "hé😃".as_bytes(), "hé😃"),
            (Charset::Ascii, b"hello\x80", "hello"),
            (Charset::Utf16le, b"a\0=\xd8\x03\xde", "a😃"),
            (Charset::Utf16be, b"\0a\0b", "ab"),
        ] {
            let mut x = String::new();
            strings(b, c, 2, |r| {
                x.push_str(r.text);
                Ok(())
            })
            .unwrap();
            assert_eq!(x, s)
        }
    }
}
