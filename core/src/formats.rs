//! Bounded container directory and metadata readers. No archive member is written to disk.
use crate::{
    Error, Result, bounded, invalid,
    scan::{Kind, identify},
};
use Kind::*;
use serde::Serialize;
use std::io::{self, Read, Seek, SeekFrom, Write};
fn at(r: &mut (impl Read + Seek), off: u64, n: usize) -> Result<Vec<u8>> {
    r.seek(SeekFrom::Start(off))?;
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn head(r: &mut (impl Read + Seek)) -> Result<(u64, Vec<u8>)> {
    let n = r.seek(SeekFrom::End(0))?;
    Ok((n, at(r, 0, n.min(512) as usize)?))
}
fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |x, &v| (x << 8) | v as u64)
}
fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |x, &v| (x << 8) | v as u64)
}
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|x| *x == 0).next().unwrap_or_default())
        .trim()
        .into()
}
fn check(ok: bool) -> Result<()> {
    if !ok {
        return Err(invalid("malformed or unsupported container"));
    }
    Ok(())
}
#[derive(Debug, Serialize)]
pub struct Entry {
    pub offset: u64,
    pub name: String,
    pub size: Option<u64>,
}
struct ZipDir {
    entries: Vec<Entry>,
    base: u64,
    end: u64,
}
fn zip(r: &mut (impl Read + Seek), n: u64) -> Result<ZipDir> {
    let start = n.saturating_sub(1 << 20);
    let tail = at(r, start, (n - start) as usize)?;
    let i = memchr::memmem::rfind(&tail, b"PK\x05\x06").ok_or_else(|| invalid("ZIP end record"))?;
    let h = &tail[i..];
    check(h.len() >= 22 && le(&h[4..8]) == 0 && h[8..10] == h[10..12])?;
    let pos = start + i as u64;
    let end = pos + 22 + le(&h[20..22]);
    check(end <= n)?;
    let mut p = pos
        .checked_sub(le(&h[12..16]))
        .ok_or_else(|| invalid("ZIP length"))?;
    let base = p
        .checked_sub(le(&h[16..20]))
        .ok_or_else(|| invalid("ZIP offset"))?;
    let mut entries = vec![];
    let mut budget = 0;
    for _ in 0..le(&h[10..12]) {
        let c = at(r, p, 46)?;
        check(c.starts_with(b"PK\x01\x02"))?;
        let len = le(&c[28..30]);
        budget += len;
        check(budget <= 4 << 20 && len > 0)?;
        let name = at(r, p + 46, len as usize)?;
        let off = base + le(&c[42..46]);
        let local = at(r, off, 30)?;
        check(
            local.starts_with(b"PK\x03\x04")
                && le(&local[26..28]) == len
                && at(r, off + 30, len as usize)? == name
                && off + 30 + len + le(&local[28..30]) + le(&c[20..24]) <= p,
        )?;
        entries.push(Entry {
            offset: off,
            name: String::from_utf8_lossy(&name).into_owned(),
            size: Some(le(&c[24..28])),
        });
        p += 46 + len + le(&c[30..32]) + le(&c[32..34]);
    }
    check(p == pos)?;
    Ok(ZipDir { entries, base, end })
}
fn tar(r: &mut (impl Read + Seek), n: u64) -> Result<Vec<Entry>> {
    let (mut p, mut entries) = (0, vec![]);
    loop {
        let h = at(r, p, 512)?;
        if h.iter().all(|v| *v == 0) {
            check(at(r, p + 512, 512)?.iter().all(|v| *v == 0))?;
            return Ok(entries);
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    x as u64
                }
            })
            .sum();
        check(sum == u64::from_str_radix(&text(&h[148..156]), 8).map_err(invalid)?)?;
        let size = u64::from_str_radix(&text(&h[124..136]), 8).map_err(invalid)?;
        let mut name = text(&h[..100]);
        if h[257..263] == *b"ustar\0" {
            let prefix = text(&h[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}")
            }
        }
        check(entries.len() < 65536 && size <= n - p - 512)?;
        entries.push(Entry {
            offset: p,
            name,
            size: Some(size),
        });
        p += 512 + size.div_ceil(512) * 512;
    }
}
pub fn archive(r: &mut (impl Read + Seek)) -> Result<Vec<Entry>> {
    let (n, h) = head(r)?;
    let kind = identify(&h).kind;
    let stream = |name: String, size| {
        Ok(vec![Entry {
            offset: 0,
            name,
            size,
        }])
    };
    match kind {
        Tar => tar(r, n),
        SevenZip => {
            check(n >= 32)?;
            r.rewind()?;
            let a = sevenz_rust2::Archive::read_with_memory_limit(
                r,
                &sevenz_rust2::Password::empty(),
                65536,
            )
            .map_err(invalid)?;
            let offset = 32u64
                .checked_add(le(&h[12..20]))
                .ok_or_else(|| invalid("7z offset"))?;
            check(offset <= n && a.files.len() <= 65536)?;
            Ok(a.files
                .into_iter()
                .map(|e| Entry {
                    offset,
                    name: e.name,
                    size: Some(e.size),
                })
                .collect())
        }
        Gzip => {
            check(n >= 18)?;
            r.rewind()?;
            let gz = flate2::read::GzDecoder::new(r.take(1 << 18));
            let header = gz.header().ok_or_else(|| invalid("gzip header"))?;
            let name = header
                .filename()
                .map(text)
                .unwrap_or_else(|| "gzip stream".into());
            stream(name, Some(le(&at(r, n - 4, 4)?)))
        }
        Xz => {
            check(n >= 32 && crc32fast::hash(&h[6..8]) as u64 == le(&h[8..12]))?;
            let f = at(r, n - 12, 12)?;
            check(
                f.ends_with(b"YZ")
                    && f[8..10] == h[6..8]
                    && crc32fast::hash(&f[4..10]) as u64 == le(&f[..4]),
            )?;
            stream("xz stream".into(), None)
        }
        Zstd => {
            check(n >= 9 && h[4] & 8 == 0)?;
            let single = h[4] & 32 != 0;
            let i = 5 + usize::from(!single) + [0, 1, 2, 4][(h[4] & 3) as usize];
            let l = [usize::from(single), 2, 4, 8][(h[4] >> 6) as usize];
            check(h.len() >= i + l + 3)?;
            stream(
                "zstd frame".into(),
                (l > 0).then(|| le(&h[i..i + l]) + if l == 2 { 256 } else { 0 }),
            )
        }
        _ => Ok(zip(r, n)?.entries),
    }
}
#[derive(Debug, Serialize)]
pub struct Field {
    pub offset: u64,
    pub key: String,
    pub value: String,
}
fn field(offset: u64, key: &str, v: impl ToString) -> Field {
    Field {
        offset,
        key: key.into(),
        value: v.to_string(),
    }
}
struct Image {
    end: u64,
    fields: Vec<Field>,
    skip: Vec<(u64, u64)>,
}
fn image(r: &mut (impl Read + Seek), kind: Kind, n: u64) -> Result<Image> {
    let mut p = if kind == Png { 8 } else { 2 };
    let (mut fields, mut skip) = (vec![], vec![]);
    let mut data = false;
    for _ in 0..1_000_000 {
        if fields.len() > 1024 || skip.len() > 65536 {
            return Err(Error::Limit("image records"));
        }
        if kind == Png {
            let h = at(r, p, 8)?;
            let len = be(&h[..4]);
            let tag = &h[4..];
            let end = p + 12 + len;
            check(end <= n)?;
            if p == 8 {
                check(tag == b"IHDR" && len == 13)?;
                let dim = at(r, p + 8, 8)?;
                fields.push(field(p + 8, "width", be(&dim[..4])));
                fields.push(field(p + 12, "height", be(&dim[4..])))
            }
            match tag {
                b"IDAT" => data = true,
                b"IEND" => {
                    check(len == 0 && data && at(r, p + 8, 4)? == [174, 66, 96, 130])?;
                    return Ok(Image { end, fields, skip });
                }
                b"tEXt" | b"iTXt" | b"zTXt" | b"eXIf" | b"tIME" => {
                    let b = at(r, p + 8, len.min(1024) as usize)?;
                    fields.push(field(p, &text(tag), String::from_utf8_lossy(&b)));
                    skip.push((p, end))
                }
                _ => {}
            }
            p = end;
        } else {
            if data {
                loop {
                    let b = at(r, p, (n - p).min(65536) as usize)?;
                    check(!b.is_empty())?;
                    if let Some(i) = memchr::memchr(255, &b) {
                        p += i as u64;
                        break;
                    }
                    p += b.len() as u64
                }
            }
            let marker = at(r, p, 2)?;
            check(marker[0] == 255)?;
            let tag = marker[1];
            match tag {
                255 => {
                    p += 1;
                    continue;
                }
                0 | 208..=215 if data => {
                    p += 2;
                    continue;
                }
                217 => {
                    check(data)?;
                    return Ok(Image {
                        end: p + 2,
                        fields,
                        skip,
                    });
                }
                _ => {}
            }
            let len = be(&at(r, p + 2, 2)?);
            let end = p + 2 + len;
            check(len >= 2 && end <= n)?;
            match tag {
                192..=195 | 197..=199 | 201..=203 | 205..=207 => {
                    check(len >= 8)?;
                    let b = at(r, p + 5, 4)?;
                    fields.push(field(p + 5, "height", be(&b[..2])));
                    fields.push(field(p + 7, "width", be(&b[2..])))
                }
                225..=237 | 239 | 254 => {
                    fields.push(field(
                        p,
                        &format!("marker {tag:02x}"),
                        text(&at(r, p + 4, (len - 2).min(1024) as usize)?),
                    ));
                    skip.push((p, end))
                }
                218 => data = true,
                _ => {}
            }
            p = end;
        }
    }
    Err(Error::Limit("image segments"))
}
fn pdf_end(r: &mut (impl Read + Seek), n: u64) -> Result<u64> {
    let start = n.saturating_sub(1 << 20);
    let b = at(r, start, (n - start) as usize)?;
    let mut i = memchr::memmem::rfind(&b, b"%%EOF").ok_or_else(|| invalid("PDF EOF"))? + 5;
    for c in [b'\r', b'\n'] {
        if b.get(i) == Some(&c) {
            i += 1
        }
    }
    Ok(start + i as u64)
}
#[derive(Debug, Serialize)]
pub struct Layout {
    pub logical_end: Option<u64>,
    pub trailing_offset: Option<u64>,
    pub polyglot: bool,
    pub zip_offset: Option<u64>,
}
pub fn layout(r: &mut (impl Read + Seek)) -> Result<Layout> {
    let (n, h) = head(r)?;
    let k = identify(&h).kind;
    let z = match zip(r, n) {
        Ok(z) => Some(z),
        Err(Error::Io(e)) if e.kind() != io::ErrorKind::UnexpectedEof => return Err(e.into()),
        Err(_) => None,
    };
    let logical_end = match k {
        Png | Jpeg => Some(image(r, k, n)?.end),
        Pdf => Some(pdf_end(r, n)?),
        Zip => Some(z.as_ref().ok_or_else(|| invalid("ZIP directory"))?.end),
        Wav | Webp => {
            let size = 8 + le(&h[4..8]);
            check((12..=n).contains(&size))?;
            Some(size)
        }
        _ => None,
    };
    let zip_offset = z.as_ref().map(|d| d.base);
    let polyglot = k != Zip && logical_end.is_some() && z.is_some_and(|d| !d.entries.is_empty());
    Ok(Layout {
        logical_end,
        trailing_offset: logical_end.filter(|&e| e < n),
        polyglot,
        zip_offset,
    })
}
pub fn metadata(r: &mut (impl Read + Seek)) -> Result<Vec<Field>> {
    let (n, h) = head(r)?;
    let k = identify(&h).kind;
    Ok(match k {
        Png | Jpeg => image(r, k, n)?.fields,
        Gif => {
            check(n >= 13)?;
            vec![
                field(6, "width", le(&h[6..8])),
                field(8, "height", le(&h[8..10])),
            ]
        }
        Wav => {
            check(n >= 36 && &h[12..16] == b"fmt ")?;
            vec![
                field(22, "channels", le(&h[22..24])),
                field(24, "rate_hz", le(&h[24..28])),
                field(34, "bits", le(&h[34..36])),
            ]
        }
        Mp3 => {
            check(n >= 10 && h[6..10].iter().all(|v| *v < 128))?;
            let size = h[6..10].iter().fold(0u64, |s, &v| (s << 7) | v as u64);
            check(size + 10 <= n)?;
            vec![field(3, "ID3 version", h[3]), field(6, "tag bytes", size)]
        }
        Mp4 => {
            check(n >= 16 && be(&h[..4]) >= 16 && be(&h[..4]) <= n)?;
            vec![
                field(8, "major brand", text(&h[8..12])),
                field(12, "minor version", be(&h[12..16])),
            ]
        }
        Pdf => {
            pdf_end(r, n)?;
            let b = at(r, 0, n.min(1 << 20) as usize)?;
            let mut fields = vec![field(5, "PDF version", text(&h[5..h.len().min(8)]))];
            for key in [
                "Title",
                "Author",
                "Subject",
                "Creator",
                "Producer",
                "CreationDate",
                "ModDate",
            ] {
                let tag = format!("/{key}");
                if let Some(i) = memchr::memmem::find(&b, tag.as_bytes()) {
                    let s = b[i + tag.len()..].trim_ascii_start();
                    if let Some(s) = s.strip_prefix(b"(") {
                        if let Some(end) = memchr::memchr(b')', s) {
                            fields.push(field(
                                i as u64,
                                key,
                                String::from_utf8_lossy(&s[..end.min(4096)]),
                            ))
                        }
                    }
                }
            }
            fields
        }
        Zip => {
            let entries = archive(r)?;
            let mut fields = vec![field(0, "entries", entries.len())];
            for e in entries {
                match e.name.as_str() {
                    "word/document.xml" | "xl/workbook.xml" | "ppt/presentation.xml" => {
                        fields.push(field(e.offset, "document", e.name))
                    }
                    "docProps/core.xml" => {
                        let l = at(r, e.offset, 30)?;
                        check(le(&l[6..8]) & 1 == 0)?;
                        let off = e.offset + 30 + le(&l[26..28]) + le(&l[28..30]);
                        r.seek(SeekFrom::Start(off))?;
                        let input = r.take(1 << 20);
                        let raw = match le(&l[8..10]) {
                            0 => bounded(input.take(e.size.unwrap_or_default()), 65536)?,
                            8 => bounded(flate2::read::DeflateDecoder::new(input), 65536)?,
                            _ => return Err(invalid("document compression")),
                        };
                        fields.push(field(off, "core.xml", String::from_utf8_lossy(&raw)))
                    }
                    _ => {}
                }
            }
            fields
        }
        _ => return Err(invalid("unsupported metadata type")),
    })
}
/// Copy only retained ranges to a fresh sink. The caller owns the sink.
pub fn strip(r: &mut (impl Read + Seek), mut w: impl Write) -> Result<()> {
    let (n, h) = head(r)?;
    let k = identify(&h).kind;
    check(matches!(k, Png | Jpeg))?;
    let im = image(r, k, n)?;
    let mut start = 0;
    for (a, b) in im.skip.into_iter().chain([(im.end, im.end)]) {
        r.seek(SeekFrom::Start(start))?;
        check(io::copy(&mut r.take(a - start), &mut w)? == a - start)?;
        start = b
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use io::Cursor;
    #[test]
    fn containers() {
        for b in [
            include_bytes!("../tests/sample.7z").as_slice(),
            include_bytes!("../tests/sample.tar"),
            include_bytes!("../tests/sample.zip"),
            include_bytes!("../tests/sample.gzip"),
            include_bytes!("../tests/sample.xz"),
            include_bytes!("../tests/sample.zstd"),
        ] {
            let e = archive(&mut Cursor::new(b)).unwrap();
            assert_eq!(e.len(), 1);
            assert_eq!(e[0].size.unwrap_or(3), 3);
            assert!(archive(&mut Cursor::new(&b[..7])).is_err())
        }
    }
    #[test]
    fn hybrid() {
        let mut b = include_bytes!("../tests/tagged.png").to_vec();
        let n = b.len();
        b.extend(include_bytes!("../tests/sample.zip"));
        let mut r = Cursor::new(b);
        let l = layout(&mut r).unwrap();
        assert_eq!(l.trailing_offset, Some(n as u64));
        assert!(l.polyglot);
        assert_eq!(metadata(&mut r).unwrap()[2].key, "tEXt");
        let mut out = vec![];
        strip(&mut r, &mut out).unwrap();
        assert_eq!(metadata(&mut Cursor::new(out)).unwrap().len(), 2)
    }
    #[test]
    fn other_metadata() {
        for b in [
            b"GIF89a\x01\0\x01\0\0\0\0".as_slice(),
            b"ID3\x03\0\0\0\0\0\0",
            b"\0\0\0\x10ftypisom\0\0\0\0",
            b"%PDF-1.4\n/Title (abc)\n%%EOF",
            include_bytes!("../tests/sample.zip"),
            include_bytes!("../tests/sample.wav"),
            include_bytes!("../tests/sample.jpg"),
        ] {
            assert!(!metadata(&mut Cursor::new(b)).unwrap().is_empty());
            assert!(metadata(&mut Cursor::new(&b[..3])).is_err())
        }
    }
}
