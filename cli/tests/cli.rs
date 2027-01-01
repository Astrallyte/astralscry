use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
fn call(dir: &Path, args: &[&str], code: i32) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_astralscry"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
#[test]
fn golden() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    fs::write(p.join("abc.bin"), b"abc").unwrap();
    assert_eq!(
        call(p, &["inspect", "abc.bin", "--json"], 0).stdout,
        include_bytes!("golden/inspect.json")
    );
    call(
        p,
        &["proof", "inspect", "abc.bin", "--out", "abc.scryproof"],
        0,
    );
    let path = p.join("abc.scryproof");
    let mut b = fs::read(&path).unwrap();
    assert_eq!(b, include_bytes!("golden/abc.scryproof"));
    let doc: Value = serde_json::from_slice(&b).unwrap();
    let argv = doc["replay"].as_array().unwrap()[1..]
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect::<Vec<_>>();
    call(p, &argv, 0);
    fs::write(p.join("abc.bin"), b"xyz").unwrap();
    call(p, &argv, 3);
    fs::write(p.join("abc.bin"), b"abc").unwrap();
    b.push(b' ');
    fs::write(&path, b).unwrap();
    call(p, &argv, 3);
    fs::write(&path,b"{\"recipe\":{\"bundle\":\"abc.scryproof\",\"file\":\"../abc.bin\",\"operation\":\"hash\"},\n").unwrap();
    call(p, &argv, 2);
}
#[test]
fn every_recipe_replays() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let png = include_bytes!("../../core/tests/tagged.png");
    for (name, b) in [
        ("x", b"abc".as_slice()),
        ("x.json", br#"{"b":1,"a":2}"#),
        ("t.png", png),
        ("t.zip", include_bytes!("../../core/tests/sample.zip")),
        ("manifest", b"352441c2 *x\n"),
        ("hash", b"352441c2\n"),
    ] {
        fs::write(p.join(name), b).unwrap()
    }
    for (i, line) in [
        "inspect t.png",
        "hash x",
        "strings x --encoding utf8 --min 2",
        "entropy x --window 2 --step 1",
        "hex x",
        "signatures t.zip",
        "metadata t.png",
        "strip-metadata t.png clean.png",
        "archive list t.zip",
        "convert timestamp 2020-01-01 --to gps",
        "convert coordinate 1,2 --to plus",
        "convert unit 1 km m",
        "convert encoding YWJj --from base64 --to hex",
        "convert data x.json --to yaml --sort",
        "convert text x x.le --to utf16le",
        "convert detect-text x",
        "verify x --hash 352441c2",
        "verify x --manifest manifest",
        "verify x --hash-file hash",
    ]
    .iter()
    .enumerate()
    {
        let file = format!("{i}.scryproof");
        let mut args = vec!["--json", "proof"];
        args.extend(line.split_whitespace());
        args.extend(["--out", &file]);
        let output = call(p, &args, 0);
        let proof: Value = serde_json::from_slice(&fs::read(p.join(&file)).unwrap()).unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(proof["report"], report[0]);
        let replay = call(p, &["replay", &file, "--json"], 0);
        let actual: Value = serde_json::from_slice(&replay.stdout).unwrap();
        assert_eq!(actual[0]["report"], report[0]);
        assert!(
            proof["records"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["offset"].is_u64())
        );
    }
    assert_eq!(fs::read(p.join("t.png")).unwrap(), png);
    assert_eq!(fs::read(p.join("x.le")).unwrap(), b"a\0b\0c\0");
    call(p, &["strip-metadata", "t.png", "t.png"], 2);
    call(p, &["verify", "x", "--hash", "00000000"], 3);
    call(p, &["hash", "missing"], 1);
    call(p, &["entropy", "x", "--window", "0"], 2);
    let o = call(p, &["--verbose", "--no-color", "hash", "x"], 0);
    assert!(!o.stderr.contains(&27));
    assert!(!o.stderr.is_empty());
    assert!(call(p, &["hash", "x", "--quiet"], 0).stdout.is_empty());
}
#[test]
fn hostile_documents() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    for (name, s) in [
        (
            "depth.yaml",
            format!("{}1{}", "[".repeat(100), "]".repeat(100)),
        ),
        ("float.toml", "n=nan".into()),
        ("broken.json", "[".into()),
    ] {
        fs::write(p.join(name), s).unwrap();
        call(p, &["convert", "data", name, "--to", "json"], 2);
    }
    fs::write(p.join("bad"), [255, 254, 1]).unwrap();
    call(p, &["convert", "text", "bad", "new", "--to", "utf8"], 2);
    assert!(!p.join("new").exists());
}
