use super::*;
use data_encoding::{BASE32, BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use std::io::{BufReader, Write};
choices!(
    Encoding,
    Utf8 = "utf8",
    Hex = "hex",
    Base64 = "base64",
    Base32 = "base32",
    Base58 = "base58",
    Base85 = "base85",
    Binary = "binary",
    Octal = "octal",
    Url = "url",
    Quoted = "quoted-printable"
);
fn ascii85(b: &[u8]) -> String {
    let mut s = String::new();
    for c in b.chunks(4) {
        let mut bytes = [0; 4];
        bytes[..c.len()].copy_from_slice(c);
        let mut v = u32::from_be_bytes(bytes);
        let mut digits = [0; 5];
        for x in digits.iter_mut().rev() {
            *x = (v % 85) as u8 + 33;
            v /= 85
        }
        s.extend(digits[..=c.len()].iter().copied().map(char::from))
    }
    s
}
fn un85(b: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![];
    let (mut n, mut v) = (0, 0u64);
    for &x in b {
        if x == b'z' && n == 0 {
            out.extend([0; 4]);
            continue;
        }
        if !(33..=117).contains(&x) {
            return Err(invalid("Ascii85 digit"));
        }
        v = v * 85 + u64::from(x - 33);
        n += 1;
        if n == 5 {
            out.extend(u32::try_from(v).map_err(invalid)?.to_be_bytes());
            n = 0;
            v = 0
        }
    }
    if n == 1 {
        return Err(invalid("Ascii85 tail"));
    }
    if n > 0 {
        for _ in n..5 {
            v = v * 85 + 84
        }
        out.extend(&u32::try_from(v).map_err(invalid)?.to_be_bytes()[..n - 1])
    }
    Ok(out)
}
pub fn encoding(s: &str, from: Encoding, to: Encoding) -> Result<String> {
    use Encoding::*;
    let b = s.as_bytes();
    if b.len() > 1 << 20 || ((from == Base58 || to == Base58) && b.len() > 16384) {
        return Err(Error::Limit("encoding input"));
    }
    let raw = match from {
        Utf8 => b.to_vec(),
        Hex => HEXLOWER_PERMISSIVE.decode(b).map_err(invalid)?,
        Base64 => BASE64.decode(b).map_err(invalid)?,
        Base32 => BASE32.decode(b).map_err(invalid)?,
        Base58 => bs58::decode(s).into_vec().map_err(invalid)?,
        Base85 => un85(b)?,
        Quoted => {
            quoted_printable::decode(b, quoted_printable::ParseMode::Strict).map_err(invalid)?
        }
        Binary | Octal => {
            let (w, base) = if from == Binary { (8, 2) } else { (3, 8) };
            let d = b
                .iter()
                .copied()
                .filter(|x| !x.is_ascii_whitespace())
                .collect::<Vec<_>>();
            if d.len() % w != 0 || !d.iter().all(u8::is_ascii_digit) {
                return Err(invalid("byte digits"));
            }
            d.chunks(w)
                .map(|x| {
                    u8::from_str_radix(std::str::from_utf8(x).map_err(invalid)?, base)
                        .map_err(invalid)
                })
                .collect::<Result<Vec<_>>>()?
        }
        Url => {
            let mut v = vec![];
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' {
                    let h = b
                        .get(i + 1..i + 3)
                        .ok_or_else(|| invalid("percent escape"))?;
                    v.extend(HEXLOWER_PERMISSIVE.decode(h).map_err(invalid)?);
                    i += 3
                } else {
                    v.push(b[i]);
                    i += 1
                }
            }
            v
        }
    };
    Ok(match to {
        Utf8 => String::from_utf8(raw).map_err(invalid)?,
        Hex => HEXLOWER.encode(&raw),
        Base64 => BASE64.encode(&raw),
        Base32 => BASE32.encode(&raw),
        Base58 => bs58::encode(raw).into_string(),
        Base85 => ascii85(&raw),
        Quoted => quoted_printable::encode_binary_to_str(raw),
        Binary => raw.iter().map(|x| format!("{x:08b}")).collect(),
        Octal => raw.iter().map(|x| format!("{x:03o}")).collect(),
        Url => raw
            .iter()
            .map(|&x| {
                if x.is_ascii_alphanumeric() || b"-._~".contains(&x) {
                    (x as char).to_string()
                } else {
                    format!("%{x:02X}")
                }
            })
            .collect(),
    })
}
choices!(
    Text,
    Utf8 = "utf8",
    Le = "utf16le",
    Be = "utf16be",
    Latin = "latin1",
    Windows = "windows-1252"
);
const C1: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ";
#[derive(Debug, Serialize)]
pub struct Detection {
    pub encoding: Text,
    pub confidence: u8,
    pub bom: usize,
}
pub fn detect(b: &[u8]) -> Detection {
    use Text::*;
    for (m, encoding) in [
        (&b"\xef\xbb\xbf"[..], Utf8),
        (b"\xff\xfe", Le),
        (b"\xfe\xff", Be),
    ] {
        if b.starts_with(m) {
            return Detection {
                encoding,
                confidence: 99,
                bom: m.len(),
            };
        }
    }
    for (i, encoding) in [(1, Le), (0, Be)] {
        if b.len() >= 4 && b.iter().skip(i).step_by(2).filter(|&&c| c == 0).count() > b.len() / 4 {
            return Detection {
                encoding,
                confidence: 80,
                bom: 0,
            };
        }
    }
    let (encoding, confidence) = if match std::str::from_utf8(b) {
        Ok(_) => true,
        Err(e) => b.len() == 65536 && e.error_len().is_none(),
    } {
        (Utf8, 75)
    } else if b.iter().any(|v| (128..160).contains(v)) {
        (Windows, 60)
    } else {
        (Latin, 50)
    };
    Detection {
        encoding,
        confidence,
        bom: 0,
    }
}
pub fn transcode(
    mut r: impl Read,
    mut w: impl Write,
    from: Option<Text>,
    to: Text,
) -> Result<Detection> {
    use Text::*;
    let mut sample = vec![];
    r.by_ref().take(65536).read_to_end(&mut sample)?;
    let mut d = detect(&sample);
    if let Some(f) = from {
        if f != d.encoding {
            d.bom = 0
        }
        d.encoding = f;
        d.confidence = 100
    }
    let mut src = BufReader::new(sample[d.bom..].chain(r)).bytes();
    let c1: Vec<_> = C1.chars().collect();
    while let Some(x) = src.next() {
        let x = x?;
        let mut next = || {
            src.next()
                .ok_or_else(|| invalid("incomplete character"))?
                .map_err(Error::from)
        };
        let c = match d.encoding {
            Latin => x as char,
            Windows => {
                if (128..160).contains(&x) {
                    c1[(x - 128) as usize]
                } else {
                    x as char
                }
            }
            Utf8 => {
                let len = match x {
                    0..=127 => 1,
                    194..=223 => 2,
                    224..=239 => 3,
                    240..=244 => 4,
                    _ => return Err(invalid("UTF-8 lead")),
                };
                let mut b = [x; 4];
                for v in &mut b[1..len] {
                    *v = next()?
                }
                std::str::from_utf8(&b[..len])
                    .map_err(invalid)?
                    .chars()
                    .next()
                    .ok_or_else(|| invalid("UTF-8"))?
            }
            Le | Be => {
                let word = if d.encoding == Le {
                    u16::from_le_bytes
                } else {
                    u16::from_be_bytes
                };
                let first = word([x, next()?]);
                let mut pair = [first, 0];
                if (0xd800..=0xdbff).contains(&first) {
                    pair[1] = word([next()?, next()?])
                }
                char::decode_utf16(pair)
                    .next()
                    .ok_or_else(|| invalid("UTF-16"))?
                    .map_err(invalid)?
            }
        };
        match to {
            Utf8 => w.write_all(c.encode_utf8(&mut [0; 4]).as_bytes())?,
            Le | Be => {
                for u in c.encode_utf16(&mut [0; 2]) {
                    let b = if to == Le {
                        u.to_le_bytes()
                    } else {
                        u.to_be_bytes()
                    };
                    w.write_all(&b)?
                }
            }
            Latin | Windows => {
                let x = if to == Windows && (128..160).contains(&(c as u32)) || c as u32 > 255 {
                    if to == Latin {
                        return Err(invalid("Latin-1 range"));
                    }
                    128 + c1
                        .iter()
                        .position(|&v| v == c)
                        .ok_or_else(|| invalid("Windows-1252 range"))?
                        as u8
                } else {
                    c as u8
                };
                w.write_all(&[x])?
            }
        }
    }
    w.flush()?;
    Ok(d)
}
#[test]
fn binary_roundtrips() {
    use Encoding::*;
    for t in [
        Hex, Base32, Base58, Base64, Base85, Binary, Octal, Url, Quoted,
    ] {
        for n in 0..=256 {
            let h = HEXLOWER.encode(&(0..n).map(|i| i as u8).collect::<Vec<_>>());
            let a = encoding(&h, Hex, t).unwrap();
            assert_eq!(encoding(&a, t, Hex).unwrap(), h, "{t:?}")
        }
    }
    assert_eq!(encoding("Hello", Utf8, Base85).unwrap(), "87cURDZ");
    assert!(encoding("%g0", Url, Hex).is_err())
}
#[test]
fn text_roundtrips() {
    use Text::*;
    for t in [Utf8, Le, Be, Latin, Windows] {
        let mut a = vec![];
        let s = match t {
            Latin => "café",
            Windows => "café €",
            _ => "hello 😃",
        };
        transcode(s.as_bytes(), &mut a, None, t).unwrap();
        let mut b = vec![];
        let d = transcode(&a[..], &mut b, None, Utf8).unwrap();
        assert_eq!(d.encoding, t);
        assert_eq!(s.as_bytes(), b)
    }
    assert!(transcode(&b"\xff\xfe\x01"[..], std::io::sink(), None, Utf8).is_err())
}
