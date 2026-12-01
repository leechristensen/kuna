//! `kuna signatures` — BSim feature vectors, one per function, as JSON.
//!
//! ```text
//!   kuna signatures <binary> [--settings N] [--max-iter N] [--debug] [-o FILE]
//!                   [--addr 0xVMA|@FILE].. [--functions a,b,..]
//!                   [--define-function S[-E][=N]|@FILE].. [--option N V]..
//!                   [--symbols FILE]
//!                   [--raw-image --target T --base VMA] [--mode ..]
//! ```
//!
//! Each function is lifted and run through the `normalize` root action, the
//! reduced pipeline Ghidra's `generateSignatures` / `debugSignatures` sign
//! (`signature_ghidra.cc`, `SignaturesAt::rawAction`), and its features come
//! from the ported `GraphSigManager`. One load serves every function. The
//! settings word is BSim's: bit 0 is the check bit, the modifiers sit above it
//! shifted left by two (`0x49`, BSim's 32-bit default, leaves constants out of
//! the hashes; `0x09` keeps them in).
//!
//! The output is observational: it adds no analysis facts of its own (the
//! prototypes `--symbols` states are the caller's) and changes no other
//! surface, so it has no option row. Schema: `docs/cli.md`.

use std::time::Instant;

use kuna_console::engine::FunctionEntry;
use kuna_decomp::kuna_sigorigin::{self, BlockOrigin, FeatureOrigin, OpOrigin};
use kuna_decomp::signature::GraphSigManager;

use crate::decompile_all::{load_program, parse_args, resolve_targets, DriverDefaults};
use crate::jsonfmt::{dumps_compact, Json};

const SCHEMA_VERSION: u64 = 1;
/// BSim's default for 32-bit programs (`medium_32.xml`): collapse indirect-copy
/// noise, leave constant values out of the hashes.
const DEFAULT_SETTINGS: u32 = 0x49;

struct Own {
    settings: u32,
    maxiter: Option<i32>,
    debug: bool,
    output: Option<String>,
}

pub fn run(argv: &[String]) -> i32 {
    match run_inner(argv) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            2
        }
    }
}

fn parse_number(text: &str, flag: &str) -> Result<u64, String> {
    let t = text.trim();
    let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => t.parse::<u64>(),
    };
    parsed.map_err(|_| format!("invalid {flag} value {text:?}"))
}

fn split_args(argv: &[String]) -> Result<Option<(Own, Vec<String>)>, String> {
    let mut own = Own { settings: DEFAULT_SETTINGS, maxiter: None, debug: false, output: None };
    let mut rest = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "--settings" => {
                let v = crate::args::take_value(argv, &mut i, a)?;
                let s = parse_number(&v, a)?;
                if s > u32::MAX as u64 || s & 1 == 0 || !GraphSigManager::test_settings(s as u32) {
                    return Err(format!(
                        "invalid --settings {v}: bit 0 must be set and only 0x1, 0x2, 0x10, 0x20 \
                         and 0x40 may sit above it (shifted left by two)"
                    ));
                }
                own.settings = s as u32;
            }
            "--max-iter" => {
                let v = crate::args::take_value(argv, &mut i, a)?;
                let n = parse_number(&v, a)?;
                if n == 0 || n > 64 {
                    return Err(format!("invalid --max-iter {v}: 1 to 64"));
                }
                own.maxiter = Some(n as i32);
            }
            "--debug" => own.debug = true,
            "-o" | "--output" => own.output = Some(crate::args::take_value(argv, &mut i, a)?),
            "--addr" => {
                let v = crate::args::take_value(argv, &mut i, a)?;
                match v.strip_prefix('@') {
                    Some(path) => {
                        let text = std::fs::read_to_string(path)
                            .map_err(|e| format!("cannot read --addr {v}: {e}"))?;
                        for word in text.split_whitespace() {
                            rest.push("--addr".into());
                            rest.push(word.to_string());
                        }
                    }
                    None => {
                        rest.push("--addr".into());
                        rest.push(v);
                    }
                }
            }
            "--json" => {}
            "-h" | "--help" => {
                usage();
                return Ok(None);
            }
            _ => rest.push(argv[i].clone()),
        }
        i += 1;
    }
    Ok(Some((own, rest)))
}

fn run_inner(argv: &[String]) -> Result<i32, String> {
    let Some((own, rest)) = split_args(argv)? else {
        return Ok(0);
    };
    let args = parse_args(&rest, "signatures")?;
    let started = Instant::now();
    let mut prog = load_program(&args, DriverDefaults::Decompile)?;
    let bound = crate::kuna_borlandsyms::last_report();
    let load_seconds = started.elapsed().as_secs_f64();
    let targets = resolve_targets(&prog, &args)?;
    let mut rows: Vec<String> = Vec::with_capacity(targets.len());
    let mut failed = 0usize;
    for FunctionEntry { name, addr, .. } in targets {
        let t0 = Instant::now();
        let byte_address = addr.get_offset();
        let declared = prog.declared_extent(byte_address);
        let arch = prog.arch_mut();
        let _load = arch.load_scope();
        let fd = kuna_decomp::decompile_drive::run_named_pipeline_variant(
            arch,
            &name,
            addr.clone(),
            declared,
            "normalize",
        );
        let report = fd.and_then(|fd| {
            kuna_sigorigin::sign_function(prog.arch(), &fd, own.settings, own.maxiter, own.debug)
        });
        let seconds = t0.elapsed().as_secs_f64();
        let mut row = vec![
            ("name".to_string(), Json::Str(name.clone())),
            ("address".to_string(), hex(byte_address)),
        ];
        match report {
            Ok(report) => {
                let total: u32 = report.vector.iter().map(|(_, n)| n).sum();
                row.push(("count".into(), num(total as u64)));
                row.push((
                    "features".into(),
                    Json::Array(
                        report
                            .vector
                            .iter()
                            .map(|(h, n)| Json::Array(vec![hex32(*h), num(*n as u64)]))
                            .collect(),
                    ),
                ));
                if own.debug {
                    row.push((
                        "debug".into(),
                        Json::Array(report.origins.iter().map(feature_json).collect()),
                    ));
                }
                row.push(("error".into(), Json::Null));
            }
            Err(error) => {
                failed += 1;
                row.push(("count".into(), num(0)));
                row.push(("features".into(), Json::Array(Vec::new())));
                row.push(("error".into(), Json::Str(error.explain().to_string())));
            }
        }
        row.push(("seconds".into(), Json::Number(format!("{seconds:.4}"))));
        rows.push(dumps_compact(&Json::Object(row)));
    }
    let mut head: Vec<(String, Json)> = vec![
        ("schemaVersion".into(), num(SCHEMA_VERSION)),
        ("settings".into(), Json::Str(format!("0x{:x}", own.settings))),
        ("maxIter".into(), num(own.maxiter.unwrap_or(3) as u64)),
        ("loadSeconds".into(), Json::Number(format!("{load_seconds:.4}"))),
        ("seconds".into(), Json::Number(format!("{:.4}", started.elapsed().as_secs_f64()))),
        ("failed".into(), num(failed as u64)),
    ];
    if let Some(report) = &bound {
        head.push(("symbols".into(), report.json()));
    }
    let head = Json::Object(head);
    let head = dumps_compact(&head);
    let mut text = String::with_capacity(rows.iter().map(String::len).sum::<usize>() + 64);
    text.push_str(&head[..head.len() - 1]);
    text.push_str(",\"functions\":[");
    for (k, row) in rows.iter().enumerate() {
        text.push_str(if k == 0 { "\n" } else { ",\n" });
        text.push_str(row);
    }
    text.push_str("\n]}\n");
    match &own.output {
        Some(path) => {
            std::fs::write(path, &text).map_err(|e| format!("cannot write {path}: {e}"))?;
            Ok(0)
        }
        None => Ok(crate::output::emit_with_status(&text, 0)),
    }
}

fn num(v: u64) -> Json {
    Json::Number(v.to_string())
}

fn hex(v: u64) -> Json {
    Json::Str(format!("0x{v:08x}"))
}

fn hex32(v: u32) -> Json {
    Json::Str(format!("0x{v:08x}"))
}

fn op_json(op: &OpOrigin) -> Json {
    Json::Object(vec![
        ("address".into(), hex(op.address)),
        ("opcode".into(), Json::Str(op.opcode.to_string())),
        ("text".into(), Json::Str(op.text.clone())),
    ])
}

fn block_json(b: &BlockOrigin) -> Json {
    Json::Object(vec![
        ("index".into(), Json::Number(b.index.to_string())),
        ("start".into(), b.start.map_or(Json::Null, hex)),
        ("stop".into(), b.stop.map_or(Json::Null, hex)),
        ("in".into(), Json::Number(b.size_in.to_string())),
        ("out".into(), Json::Number(b.size_out.to_string())),
        ("roots".into(), Json::Array(b.roots.iter().map(op_json).collect())),
    ])
}

fn feature_json(f: &FeatureOrigin) -> Json {
    let mut row = vec![
        ("hash".to_string(), hex32(f.hash)),
        ("kind".to_string(), Json::Str(f.kind.to_string())),
    ];
    if let Some(op) = &f.op {
        row.push(("op".into(), op_json(op)));
    }
    if let Some(prev) = &f.prev {
        row.push(("prev".into(), op_json(prev)));
    }
    if let Some(b) = &f.block {
        row.push(("block".into(), block_json(b)));
    }
    if !f.inputs.is_empty() {
        row.push(("inputs".into(), Json::Array(f.inputs.iter().map(|h| hex32(*h)).collect())));
    }
    Json::Object(row)
}

fn usage() {
    eprintln!(
        "usage: kuna signatures <binary> [--settings N] [--max-iter N] [--debug] [-o FILE]\n\
         \x20                      [--addr 0xVMA|@FILE].. [--functions a,b,..]\n\
         \x20                      [--define-function S[-E][=N]|@FILE].. [--option N V]..\n\
         \x20                      [--symbols FILE]\n\
         \x20                      [--mode auto|reliable|aggressive|fast]\n\
         \x20                      [--raw-image --target T --base VMA]\n\
         \n\
         BSim feature vectors: each function is lifted, run through the `normalize`\n\
         action and hashed by the signature engine. One JSON document,\n\
         {{schemaVersion,settings,maxIter,loadSeconds,seconds,failed,functions:[..]}},\n\
         one function per line: {{name,address,count,features:[[hash,count]..],\n\
         debug?,error,seconds}}.\n\
         --settings N   BSim's settings word (default 0x49: constants left out of the\n\
         \x20              hashes; 0x09 keeps them in). Bit 0 must be set; above it,\n\
         \x20              shifted left by two: 0x1 collapse sizes, 0x2 collapse\n\
         \x20              indirect-copy noise, 0x10 no constants, 0x20 no inputs,\n\
         \x20              0x40 no globals.\n\
         --max-iter N   data-flow iterations (default 3).\n\
         --debug        each feature with its kind (varnode, block, copy), its hash and\n\
         \x20              its origin: the defining op's address, opcode and expression;\n\
         \x20              a block's range, degree and root ops.\n\
         --addr @FILE   one address per whitespace-separated word of FILE.\n\
         --symbols FILE Borland prototypes by address: a linker name per line and\n\
         \x20              ret=, this=, conv=, args= (docs/cli.md); callers and the\n\
         \x20              function itself are lifted under them."
    );
}
