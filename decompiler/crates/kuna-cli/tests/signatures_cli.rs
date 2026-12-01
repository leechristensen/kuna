//! `kuna signatures`: BSim feature vectors for many functions in one load. Two
//! byte-identical bodies at two addresses give one vector; a body that differs
//! only in a constant gives another vector exactly when the settings hash
//! constants; `--debug` says where each feature comes from.

use crate::common;
use serde_json::Value;

/// `mov eax,[esp+4]; add eax,IMM; ret`, three copies 0x20 apart: IMM 5, 5, 7.
fn raw_image() -> String {
    let body = |imm: u8| vec![0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, imm, 0xc3];
    let mut bytes = Vec::new();
    for imm in [5u8, 5, 7] {
        let mut b = body(imm);
        b.resize(0x20, 0xcc);
        bytes.extend(b);
    }
    let path = common::scratch_file("signatures", "bin");
    std::fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

fn sign(image: &str, extra: &[&str]) -> Value {
    let mut args = vec![
        "signatures", image, "--raw-image", "--target", "x86:LE:32:default", "--base", "0x1000",
        "--addr", "0x1000", "--addr", "0x1020", "--addr", "0x1040",
        "--define-function", "0x1000-0x1008", "--define-function", "0x1020-0x1028",
        "--define-function", "0x1040-0x1048",
    ];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "{stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

fn features(doc: &Value, k: usize) -> Value {
    doc["functions"][k]["features"].clone()
}

#[test]
fn identical_bodies_give_identical_vectors() {
    let image = raw_image();
    let doc = sign(&image, &[]);
    assert_eq!(doc["settings"], "0x49");
    assert_eq!(doc["functions"].as_array().unwrap().len(), 3);
    assert!(doc["functions"][0]["count"].as_u64().unwrap() > 0, "{doc}");
    assert_eq!(features(&doc, 0), features(&doc, 1));
    assert_eq!(features(&doc, 0), features(&doc, 2), "0x49 leaves constants out of the hashes");
    let with_constants = sign(&image, &["--settings", "0x9"]);
    assert_eq!(features(&with_constants, 0), features(&with_constants, 1));
    assert_ne!(features(&with_constants, 0), features(&with_constants, 2), "0x9 hashes the constant");
}

#[test]
fn debug_names_each_feature_origin() {
    let image = raw_image();
    let doc = sign(&image, &["--settings", "0x9", "--debug"]);
    let debug = doc["functions"][0]["debug"].as_array().unwrap();
    let total: u64 = doc["functions"][0]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f[1].as_u64().unwrap())
        .sum();
    assert_eq!(debug.len() as u64, total, "one origin per feature");
    for f in debug {
        assert!(matches!(f["kind"].as_str(), Some("varnode" | "block" | "copy")), "{f}");
    }
    let add = debug
        .iter()
        .find(|f| f["kind"] == "varnode" && f["op"]["opcode"] == "INT_ADD")
        .unwrap_or_else(|| panic!("no INT_ADD feature: {debug:?}"));
    assert_eq!(add["op"]["address"], "0x00001004");
    assert!(add["op"]["text"].as_str().unwrap().contains("+ 0x5"), "{add}");
    let ret = debug
        .iter()
        .find(|f| f["kind"] == "block" && f["op"]["opcode"] == "RETURN")
        .unwrap_or_else(|| panic!("no RETURN block feature: {debug:?}"));
    assert_eq!(ret["block"]["start"], "0x00001000");
    assert_eq!(ret["block"]["in"], 0);
}

#[test]
fn bad_settings_are_refused() {
    let image = raw_image();
    let (_, stderr, code) = common::run_kuna(&[
        "signatures", &image, "--raw-image", "--target", "x86:LE:32:default", "--base", "0x1000",
        "--addr", "0x1000", "--settings", "0x48",
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("--settings"), "{stderr}");
}

#[test]
fn many_functions_of_a_borland_image() {
    let image = common::fixture("borlandabi_bcc32.exe");
    let (stdout, stderr, code) = common::run_kuna(&[
        "signatures", &image, "--addr", "0x401108", "--addr", "0x401114", "--addr", "0x401130",
    ]);
    assert_eq!(code, 0, "{stderr}");
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(doc["failed"], 0, "{doc}");
    for f in doc["functions"].as_array().unwrap() {
        assert!(f["error"].is_null(), "{f}");
        assert!(f["count"].as_u64().unwrap() > 0, "{f}");
    }
}

/// The call a root op of `main` (0x401140) makes to `scale` (0x401130), rendered.
fn scale_call(extra: &[&str]) -> (Value, String) {
    let image = common::fixture("borlandabi_bcc32.exe");
    let mut args = vec!["signatures", image.as_str(), "--addr", "0x401140", "--settings", "0x9", "--debug"];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "{stderr}");
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    let call = doc["functions"][0]["debug"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["op"]["text"].as_str())
        .find(|t| t.starts_with("CALL 0x00401130("))
        .unwrap_or_else(|| panic!("no call to scale: {doc}"))
        .to_string();
    (doc, call)
}

/// `--symbols` binds each Borland name's prototype: `scale(float, int *, float)`
/// passes the pointer in EAX and both floats on the stack, and a caller that
/// knows it sees all three (docs/borland.md, gap 2).
#[test]
fn symbols_bind_borland_prototypes() {
    let (_, guessed) = scale_call(&[]);
    assert_eq!(guessed, "CALL 0x00401130( 0x40c2b8 )");
    let path = common::scratch_file("borlandsyms", "txt");
    std::fs::write(
        &path,
        "# address, linker name, what the name does not say\n\
         0x401108 @mix3$qqriii ret=i4\n\
         0x401114 @pick5$qqriiiii ret=i4\n\
         0x401130 @scale$qqrfpif ret=f4\n\
         0x401000 @Unknown@member$qqrv\n",
    )
    .unwrap();
    let (doc, bound) = scale_call(&["--symbols", path.to_str().unwrap()]);
    assert_eq!(bound, "CALL 0x00401130( 0x40000000, 0x40c2b8, 0x3fc00000 )");
    assert_eq!(doc["symbols"]["declared"], 3, "{doc}");
    assert_eq!(doc["symbols"]["skipped"]["a member whose implicit this is not stated"], 1, "{doc}");
}
