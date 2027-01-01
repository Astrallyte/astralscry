#![forbid(unsafe_code)]
use astralscry::{
    Error, Result,
    convert::*,
    proof::{self, Operation as Op, Recipe},
    scan::{self, Charset},
};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufWriter, Cursor, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use tempfile::NamedTempFile;
#[derive(Parser)]
#[command(name="astralscry",version,about="Inspect files offline and reproduce conversions",color=clap::ColorChoice::Never)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true)]
    quiet: bool,
    #[arg(long, global = true)]
    verbose: bool,
    #[arg(long, global = true)]
    no_color: bool,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    #[command(flatten)]
    Run(Command),
    /// Record a canonical bundle and report. Never overwrite existing files.
    Proof {
        #[arg(long, global = true)]
        out: Option<PathBuf>,
        #[command(subcommand)]
        command: Command,
    },
    /// Verify evidence, using a local file beside the bundle or an explicit path.
    Replay {
        bundle: PathBuf,
        #[arg(long)]
        input: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum Command {
    Inspect {
        file: PathBuf,
    },
    Hash {
        file: PathBuf,
    },
    Strings {
        file: PathBuf,
        #[arg(long, default_value_t = 4)]
        min: usize,
        #[arg(long,default_value="ascii",value_parser=["ascii","utf8","utf16le","utf16be"])]
        encoding: String,
    },
    Entropy {
        file: PathBuf,
        #[arg(long, default_value_t = 65536)]
        window: usize,
        #[arg(long)]
        step: Option<usize>,
    },
    Hex {
        file: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[arg(long, default_value_t = 256)]
        length: usize,
    },
    Signatures {
        file: PathBuf,
    },
    Metadata {
        file: PathBuf,
    },
    StripMetadata {
        input: PathBuf,
        output: PathBuf,
    },
    #[command(subcommand)]
    Archive(Archive),
    #[command(subcommand)]
    Convert(Convert),
    Verify {
        file: PathBuf,
        #[arg(long, group = "source")]
        hash: Option<String>,
        #[arg(long, alias = "manifest", group = "source")]
        hash_file: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum Archive {
    List { file: PathBuf },
}
#[derive(Subcommand)]
enum Convert {
    Timestamp {
        #[arg(allow_hyphen_values = true)]
        value: String,
        #[arg(long)]
        from: Option<Epoch>,
        #[arg(long, default_value = "rfc3339")]
        to: Epoch,
    },
    Coordinate {
        #[arg(allow_hyphen_values = true)]
        value: String,
        #[arg(long, default_value = "decimal")]
        from: Grid,
        #[arg(long, default_value = "dms")]
        to: Grid,
    },
    Unit {
        #[arg(allow_negative_numbers = true)]
        value: String,
        from: Unit,
        to: Unit,
    },
    Encoding {
        #[arg(allow_hyphen_values = true)]
        value: String,
        #[arg(long)]
        from: Encoding,
        #[arg(long)]
        to: Encoding,
    },
    Data {
        input: PathBuf,
        #[arg(long)]
        from: Option<Data>,
        #[arg(long)]
        to: Data,
        #[arg(long)]
        sort: bool,
    },
    Text {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        from: Option<Text>,
        #[arg(long)]
        to: Text,
    },
    DetectText {
        input: PathBuf,
    },
}
fn bad(s: &str) -> Error {
    Error::Invalid(s.into())
}
fn name(p: &Path) -> Result<&str> {
    p.file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| bad("UTF-8 filename required"))
}
fn open(p: &Path) -> Result<File> {
    let f = File::open(p)?;
    if !f.metadata()?.is_file() {
        return Err(bad("regular files only"));
    }
    Ok(f)
}
impl Command {
    fn resolve(self) -> Result<(Op, Option<PathBuf>, Option<PathBuf>)> {
        use Command::*;
        let (op, file) = match self {
            Inspect { file } => (Op::Inspect, file),
            Hash { file } => (Op::Hash, file),
            Strings {
                file,
                min,
                encoding,
            } => {
                let encoding: Charset = serde_json::from_value(Value::String(encoding))?;
                (Op::Strings { encoding, min }, file)
            }
            Entropy { file, window, step } => (
                Op::Entropy {
                    window,
                    step: step.unwrap_or(window.div_ceil(2)),
                },
                file,
            ),
            Hex {
                file,
                offset,
                length,
            } => (Op::Hex { offset, length }, file),
            Signatures { file } => (Op::Signatures, file),
            Metadata { file } => (Op::Metadata, file),
            StripMetadata { input, output } => {
                return Ok((Op::StripMetadata, Some(input), Some(output)));
            }
            Archive(crate::Archive::List { file }) => (Op::Archive, file),
            Verify {
                file,
                hash,
                hash_file,
            } => {
                let expected = match (hash, hash_file) {
                    (Some(s), None) => s,
                    (None, Some(p)) => scan::expected(open(&p)?, name(&file)?)?,
                    _ => return Err(bad("provide --hash, --hash-file or --manifest")),
                };
                (Op::Verify { expected }, file)
            }
            Convert(c) => {
                use crate::Convert::*;
                let op = match c {
                    Timestamp { value, from, to } => {
                        let from = from.unwrap_or_else(|| {
                            if value.contains('T') || value.matches('-').count() >= 2 {
                                Epoch::Iso
                            } else {
                                Epoch::Unix
                            }
                        });
                        Op::Timestamp { value, from, to }
                    }
                    Coordinate { value, from, to } => Op::Coordinate { value, from, to },
                    Unit { value, from, to } => Op::Unit { value, from, to },
                    Encoding { value, from, to } => Op::Encoding { value, from, to },
                    Data {
                        input,
                        from,
                        to,
                        sort,
                    } => {
                        let from = match from {
                            Some(f) => f,
                            None => match input.extension().and_then(|x| x.to_str()) {
                                Some("yml") => crate::Data::Yaml,
                                Some(x) => x.parse()?,
                                None => return Err(bad("specify --from")),
                            },
                        };
                        return Ok((Op::Data { from, to, sort }, Some(input), None));
                    }
                    Text {
                        input,
                        output,
                        from,
                        to,
                    } => return Ok((Op::Text { from, to }, Some(input), Some(output))),
                    DetectText { input } => return Ok((Op::DetectText, Some(input), None)),
                };
                return Ok((op, None, None));
            }
        };
        Ok((op, Some(file), None))
    }
}
fn temp(p: &Path) -> Result<NamedTempFile> {
    if p.try_exists()? {
        return Err(bad("output already exists"));
    }
    Ok(NamedTempFile::new_in(
        p.parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?)
}
fn save(f: NamedTempFile, p: &Path) -> Result<()> {
    f.as_file().sync_all()?;
    f.persist_noclobber(p).map_err(|e| e.error)?;
    Ok(())
}
fn human(w: &mut impl Write, v: &Value, depth: usize) -> Result<()> {
    let pad = "  ".repeat(depth);
    match v {
        Value::Object(m) if m.contains_key("hex") => writeln!(
            w,
            "{pad}{:08x}  {:47}  |{}|",
            v["offset"].as_u64().unwrap_or_default(),
            v["hex"].as_str().unwrap_or_default(),
            v["ascii"].as_str().unwrap_or_default()
        )?,
        Value::Object(m) if m.contains_key("document") => {
            write!(w, "{}", v["document"].as_str().unwrap_or_default())?
        }
        Value::Object(m) => {
            for (k, x) in m {
                if x.is_object() || x.is_array() {
                    writeln!(w, "{pad}{k}:")?;
                    human(w, x, depth + 1)?
                } else {
                    writeln!(w, "{pad}{k}: {x}")?
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                human(w, x, depth)?
            }
        }
        _ => writeln!(w, "{pad}{v}")?,
    }
    Ok(())
}
fn run(cli: Cli) -> Result<()> {
    let mut stdout = BufWriter::new(io::stdout().lock());
    let mut first = true;
    let mut emit = |v: Value| -> Result<()> {
        if !cli.quiet {
            if cli.json {
                stdout.write_all(if first { b"[" } else { b"," })?;
                serde_json::to_writer(&mut stdout, &v)?
            } else {
                human(&mut stdout, &v, 0)?
            }
            first = false
        }
        Ok(())
    };
    if cli.verbose && !cli.quiet {
        let msg = if !cli.no_color && io::stderr().is_terminal() && !cli.json {
            "\x1b[36mAstralscry\x1b[0m"
        } else {
            "Astralscry"
        };
        writeln!(
            io::stderr(),
            "{msg} {} | offline | zero-based offsets",
            env!("CARGO_PKG_VERSION")
        )?
    }
    match cli.action {
        Action::Replay { bundle, input } => {
            let mut b = open(&bundle)?;
            let recipe = proof::read_recipe(&b)?;
            let report = if let Some(s) = recipe.file {
                let p = if let Some(p) = input {
                    p
                } else {
                    let path = Path::new(&s);
                    if s.contains(['/', '\\', ':', '\0']) || name(path)? != s {
                        return Err(bad("unsafe replay name"));
                    }
                    let p = bundle.with_file_name(s);
                    if p.symlink_metadata()?.is_symlink() {
                        return Err(bad("use --input for symlink"));
                    }
                    p
                };
                proof::replay(&mut b, &mut open(&p)?)?
            } else {
                proof::replay(&mut b, &mut Cursor::new([]))?
            };
            emit(json!({"verified":true,"report":report}))?
        }
        action => {
            let (cmd, bundle) = match action {
                Action::Proof { command, out } => (
                    command,
                    Some(out.ok_or_else(|| bad("proof requires --out"))?),
                ),
                Action::Run(command) => (command, None),
                _ => return Err(bad("action")),
            };
            let (operation, file, output) = cmd.resolve()?;
            let recipe = Recipe {
                bundle: bundle
                    .as_deref()
                    .map(name)
                    .transpose()?
                    .unwrap_or_default()
                    .to_owned(),
                file: file.as_deref().map(name).transpose()?.map(str::to_owned),
                operation,
            };
            let mut artifact = output.as_deref().map(temp).transpose()?;
            let mut discard = io::sink();
            let sink: &mut dyn Write = match &mut artifact {
                Some(f) => f,
                None => &mut discard,
            };
            let mut execute = |r: &mut dyn Source| -> Result<()> {
                let mut reader = r;
                if let Some(p) = bundle.as_deref() {
                    if output.as_deref() == Some(p) {
                        return Err(bad("distinct outputs required"));
                    }
                    let mut f = temp(p)?;
                    let report = recipe.prove(&mut reader, &mut *sink, &mut f)?;
                    save(f, p)?;
                    emit(serde_json::to_value(report)?)?
                } else {
                    recipe
                        .operation
                        .execute(&mut reader, &mut *sink, &mut emit)?
                }
                Ok(())
            };
            if let Some(p) = file {
                execute(&mut open(&p)?)?
            } else {
                execute(&mut Cursor::new([]))?
            }
            if let (Some(f), Some(p)) = (artifact, output) {
                save(f, &p)?
            }
        }
    }
    if cli.json && !cli.quiet {
        stdout.write_all(if first { b"[]\n" } else { b"]\n" })?
    }
    stdout.flush()?;
    Ok(())
}
trait Source: io::Read + io::Seek {}
impl<T: io::Read + io::Seek> Source for T {}
fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if !e.use_stderr() {
                let _ = e.print();
                return ExitCode::SUCCESS;
            }
            if std::env::args_os().any(|x| x == "--json") {
                let _ = writeln!(io::stderr(), "{}", json!({"error":e.to_string(),"code":2}));
            } else {
                let _ = e.print();
            }
            return ExitCode::from(2);
        }
    };
    let json = cli.json;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let code = match e {
                Error::Mismatch(_) => 3,
                Error::Io(_) => 1,
                _ => 2,
            };
            if json {
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    json!({"error":e.to_string(),"code":code})
                );
            } else {
                let _ = writeln!(io::stderr(), "error: {}", e.to_string().escape_debug());
            }
            ExitCode::from(code)
        }
    }
}
