//! Typed operations and canonical streaming evidence. Recipes never contain executable commands.
use crate::{Error, Result, convert::*, formats, invalid, scan::*};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, Write};
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Inspect,
    Hash,
    Strings {
        encoding: Charset,
        min: usize,
    },
    Entropy {
        window: usize,
        step: usize,
    },
    Hex {
        offset: u64,
        length: usize,
    },
    Signatures,
    Metadata,
    StripMetadata,
    Archive,
    Verify {
        expected: String,
    },
    Timestamp {
        value: String,
        from: Epoch,
        to: Epoch,
    },
    Coordinate {
        value: String,
        from: Grid,
        to: Grid,
    },
    Unit {
        value: String,
        from: Unit,
        to: Unit,
    },
    Encoding {
        value: String,
        from: Encoding,
        to: Encoding,
    },
    Data {
        from: Data,
        to: Data,
        sort: bool,
    },
    Text {
        from: Option<Text>,
        to: Text,
    },
    DetectText,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub bundle: String,
    pub file: Option<String>,
    pub operation: Operation,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub input_sha256: String,
    pub size: u64,
    pub detected: Signature,
    pub records: u64,
    pub output_sha256: String,
    pub artifact_sha256: Option<String>,
    pub limitations: &'static str,
}
struct Tee<W> {
    w: W,
    hash: Sha256,
}
impl<W: Write> Write for Tee<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.w.write(b)?;
        self.hash.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}
impl<W: Write> Tee<W> {
    fn new(w: W) -> Self {
        Self {
            w,
            hash: Sha256::new(),
        }
    }
    fn digest(self) -> String {
        HEXLOWER.encode(&self.hash.finalize())
    }
}
impl Operation {
    pub fn literal(&self) -> Option<&str> {
        use Operation::*;
        match self {
            Timestamp { value, .. }
            | Coordinate { value, .. }
            | Unit { value, .. }
            | Encoding { value, .. } => Some(value),
            _ => None,
        }
    }
    /// Emit offset-bearing JSON records in order; only strip and text use the binary sink.
    pub fn execute(
        &self,
        r: &mut (impl Read + Seek),
        w: impl Write,
        mut emit: impl FnMut(Value) -> Result<()>,
    ) -> Result<()> {
        use Operation::*;
        r.rewind()?;
        match self {
            Inspect => {
                let h = hash(&mut *r)?;
                r.rewind()?;
                let b = crate::bounded(r.take(512), 512)?;
                let detected = identify(&b);
                let layout = match formats::layout(r) {
                    Ok(l) => json!(l),
                    Err(Error::Io(e)) if e.kind() != io::ErrorKind::UnexpectedEof => {
                        return Err(e.into());
                    }
                    Err(e) => json!({"uncertainty":e.to_string()}),
                };
                let whole = entropy(
                    {
                        r.rewind()?;
                        &mut *r
                    },
                    65536,
                    65536,
                    |_| Ok(()),
                )?;
                emit(
                    json!({"offset":0,"detected":detected,"hashes":h,"entropy":whole,"layout":layout,"preview":preview(r,0,64)?}),
                )?;
                r.rewind()?;
                signatures(r, |s| emit(json!({"offset":s.offset,"embedded":s})))?
            }
            Hash => emit(json!({"offset":0,"hashes":hash(r)?}))?,
            Verify { expected } => {
                let h = hash(r)?;
                if !h.verify(expected)? {
                    return Err(Error::Mismatch("checksum"));
                }
                emit(json!({"offset":0,"verified":true,"hashes":h}))?
            }
            Strings { encoding, min } => {
                strings(r, *encoding, *min, |s| emit(serde_json::to_value(s)?))?
            }
            Entropy { window, step } => {
                let h = entropy(r, *window, *step, |s| emit(serde_json::to_value(s)?))?;
                emit(json!({"offset":0,"whole":h}))?
            }
            Hex { offset, length } => {
                for row in preview(r, *offset, *length)? {
                    emit(serde_json::to_value(row)?)?
                }
            }
            Signatures => signatures(r, |s| emit(serde_json::to_value(s)?))?,
            Metadata => {
                for f in formats::metadata(r)? {
                    emit(serde_json::to_value(f)?)?
                }
            }
            Archive => {
                for e in formats::archive(r)? {
                    emit(serde_json::to_value(e)?)?
                }
            }
            StripMetadata => {
                for f in formats::metadata(r)? {
                    emit(serde_json::to_value(f)?)?
                }
                formats::strip(r, w)?
            }
            Timestamp { value, from, to } => {
                emit(json!({"offset":0,"timestamp":timestamp(value,*from,*to)?}))?
            }
            Coordinate { value, from, to } => {
                emit(json!({"offset":0,"coordinate":coordinate(value,*from,*to)?}))?
            }
            Unit { value, from, to } => emit(
                json!({"offset":0,"value":unit(value.parse().map_err(invalid)?,*from,*to)?,"unit":to}),
            )?,
            Encoding { value, from, to } => {
                emit(json!({"offset":0,"value":encoding(value,*from,*to)?}))?
            }
            Data { from, to, sort } => {
                emit(json!({"offset":0,"document":data(r,*from,*to,*sort)?}))?
            }
            Text { from, to } => emit(
                json!({"offset":0,"source":transcode(r,BufWriter::new(w),*from,*to)?,"target":to}),
            )?,
            DetectText => {
                emit(json!({"offset":0,"source":detect(&crate::bounded(r.take(65536),65536)?)}))?
            }
        }
        Ok(())
    }
}
const VERSION: &str = env!("CARGO_PKG_VERSION");
const LIMIT: usize = 8 << 20;
impl Recipe {
    /// Canonical evidence JSON. File input must be stable and seekable; inline recipes use the literal itself.
    pub fn prove(
        &self,
        r: &mut (impl Read + Seek),
        artifact: impl Write,
        out: impl Write,
    ) -> Result<Report> {
        if self.file.is_some() == self.operation.literal().is_some() {
            return Err(invalid("recipe source"));
        }
        let mut out = BufWriter::new(out);
        let header = serde_json::to_vec(self)?;
        if header.len() >= LIMIT {
            return Err(Error::Limit("recipe"));
        }
        out.write_all(b"{\"recipe\":")?;
        out.write_all(&header)?;
        out.write_all(b",\n\"records\":")?;
        let mut records = 0;
        let mut result = Tee::new(&mut out);
        result.write_all(b"[")?;
        let mut artifact = Tee::new(artifact);
        let mut emit = |item: Value| {
            if records > 0 {
                result.write_all(b",")?
            }
            serde_json::to_writer(&mut result, &item)?;
            records += 1;
            Ok(())
        };
        let (input_sha256, size, detected) = if let Some(s) = self.operation.literal() {
            let mut c = Cursor::new(s.as_bytes());
            self.operation.execute(&mut c, &mut artifact, &mut emit)?;
            (
                HEXLOWER.encode(&Sha256::digest(s.as_bytes())),
                s.len() as u64,
                identify(s.as_bytes()),
            )
        } else {
            r.rewind()?;
            let detected = identify(&crate::bounded(r.take(512), 512)?);
            r.rewind()?;
            let mut input = Tee::new(io::sink());
            let size = io::copy(r, &mut input)?;
            let digest = input.digest();
            self.operation.execute(r, &mut artifact, &mut emit)?;
            r.rewind()?;
            let mut check = Tee::new(io::sink());
            io::copy(r, &mut check)?;
            if digest != check.digest() {
                return Err(Error::Mismatch("input changed during proof"));
            }
            (digest, size, detected)
        };
        result.write_all(b"]")?;
        let output_sha256 = result.digest();
        artifact.flush()?;
        let artifact_sha256 = matches!(
            self.operation,
            Operation::StripMetadata | Operation::Text { .. }
        )
        .then(|| artifact.digest());
        let report = Report {
            input_sha256,
            size,
            detected,
            records,
            output_sha256,
            artifact_sha256,
            limitations: "Magic and encoding scores are heuristic. Offsets are source bytes; container members may reference their directory. A match proves reproducibility, not authenticity.",
        };
        out.write_all(b",\n\"report\":")?;
        serde_json::to_writer(&mut out, &report)?;
        write!(out, ",\n\"version\":\"{VERSION}\",\"replay\":")?;
        serde_json::to_writer(&mut out, &["astralscry", "replay", "--", &self.bundle])?;
        out.write_all(b",\"human_report\":")?;
        let summary = format!(
            "Astralscry {VERSION}: {size} input bytes, {:?} (score {}/100), {records} records.\nInput SHA-256: {}\nRecords SHA-256: {}\n{}",
            report.detected.kind,
            report.detected.confidence,
            report.input_sha256,
            report.output_sha256,
            report.limitations
        );
        serde_json::to_writer(&mut out, &summary)?;
        out.write_all(b"}\n")?;
        out.flush()?;
        Ok(report)
    }
}
/// Read only the bounded recipe. Never interpret a recipe as a path or shell command.
pub fn read_recipe(r: impl Read) -> Result<Recipe> {
    let mut line = vec![];
    BufReader::new(r.take(LIMIT as u64 + 32)).read_until(b'\n', &mut line)?;
    let b = line
        .strip_prefix(b"{\"recipe\":")
        .and_then(|x| x.strip_suffix(b",\n"))
        .ok_or_else(|| invalid("proof header"))?;
    Ok(serde_json::from_slice(b)?)
}
struct Compare<R>(R);
impl<R: Read> Write for Compare<R> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut block = [0; 8192];
        for c in b.chunks(block.len()) {
            self.0.read_exact(&mut block[..c.len()])?;
            if &block[..c.len()] != c {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
/// Recompute and compare every byte, including both hashes. Discard derived artifacts.
pub fn replay(bundle: &mut (impl Read + Seek), input: &mut (impl Read + Seek)) -> Result<Report> {
    bundle.rewind()?;
    let recipe = read_recipe(&mut *bundle)?;
    bundle.rewind()?;
    let mut cmp = Compare(BufReader::new(bundle));
    let report = match recipe.prove(input, io::sink(), &mut cmp) {
        Err(Error::Io(e))
            if matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ) =>
        {
            return Err(Error::Mismatch("bundle"));
        }
        Err(Error::Json(e)) if e.is_io() => return Err(Error::Mismatch("records")),
        res => res?,
    };
    if !cmp.0.fill_buf()?.is_empty() {
        return Err(Error::Mismatch("trailing proof bytes"));
    }
    Ok(report)
}
