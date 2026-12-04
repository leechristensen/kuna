//! `kuna signatures` — BSim feature vectors, one per function, as JSON.
//!
//! ```text
//!   kuna signatures <binary> [--settings N] [--max-iter N] [--debug] [-o FILE]
//!                   [--addr 0xVMA|@FILE].. [--functions a,b,..]
//!                   [--define-function S[-E][=N]|@FILE].. [--option N V]..
//!                   [--symbols FILE] [--context N]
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

use std::collections::BTreeMap;
use std::time::Instant;

use kuna_base::address::Address;
use kuna_base::error::KunaResult;
use kuna_console::engine::{ConsoleProgram, FunctionEntry};
use kuna_decomp::kuna_sigorigin::{self, BlockOrigin, FeatureOrigin, OpOrigin, SignatureReport};
use kuna_decomp::signature::GraphSigManager;

use crate::callgraph::CallGraph;
use crate::decompile_all::{load_program, parse_args, resolve_targets, DriverDefaults};
use crate::kuna_sigcontext::{self, Edge, Neighbourhood};
use crate::jsonfmt::{dumps_compact, Json};

const SCHEMA_VERSION: u64 = 1;
/// BSim's default for 32-bit programs (`medium_32.xml`): collapse indirect-copy
/// noise, leave constant values out of the hashes.
const DEFAULT_SETTINGS: u32 = 0x49;

struct Own {
    settings: u32,
    maxiter: Option<i32>,
    debug: bool,
    context: usize,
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
    let mut own = Own { settings: DEFAULT_SETTINGS, maxiter: None, debug: false, context: 0, output: None };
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
            "--context" => {
                let v = crate::args::take_value(argv, &mut i, a)?;
                let n = parse_number(&v, a)?;
                if n > kuna_sigcontext::MAX_HOPS as u64 {
                    return Err(format!("invalid --context {v}: 0 to {}", kuna_sigcontext::MAX_HOPS));
                }
                own.context = n as usize;
            }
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

fn sign(
    prog: &mut ConsoleProgram,
    own: &Own,
    name: &str,
    addr: &Address,
    debug: bool,
) -> KunaResult<SignatureReport> {
    let declared = prog.declared_extent(addr.get_offset());
    let arch = prog.arch_mut();
    let _load = arch.load_scope();
    let fd = kuna_decomp::decompile_drive::run_named_pipeline_variant(
        arch,
        name,
        addr.clone(),
        declared,
        "normalize",
    )?;
    kuna_sigorigin::sign_function(prog.arch(), &fd, own.settings, own.maxiter, debug)
}

fn vector_json(vector: &[(u32, u32)]) -> Json {
    Json::Array(vector.iter().map(|(h, n)| Json::Array(vec![hex32(*h), num(*n as u64)])).collect())
}

fn edges_json(n: &Neighbourhood, names: &BTreeMap<u64, String>, edges: &[Edge]) -> Json {
    Json::Array(
        edges
            .iter()
            .map(|e| {
                let mut row = vec![
                    ("address".to_string(), hex(e.address)),
                    ("name".to_string(), names.get(&e.address).map_or(Json::Null, |s| Json::Str(s.clone()))),
                    ("kind".to_string(), Json::Str(e.kind.as_str().into())),
                ];
                if let Some(import) = n.import(e.address) {
                    row.push(("import".into(), Json::Str(import.to_string())));
                }
                Json::Object(row)
            })
            .collect(),
    )
}

fn run_inner(argv: &[String]) -> Result<i32, String> {
    let Some((own, rest)) = split_args(argv)? else {
        return Ok(0);
    };
    let args = parse_args(&rest, "signatures")?;
    if own.context > 0 && args.raw_image {
        return Err("--context needs a container image: the call graph is not built for --raw-image".into());
    }
    let started = Instant::now();
    let mut prog = load_program(&args, DriverDefaults::Decompile)?;
    let bound = crate::kuna_borlandsyms::last_report();
    let load_seconds = started.elapsed().as_secs_f64();
    let targets = resolve_targets(&prog, &args)?;
    let mut rows: Vec<Vec<(String, Json)>> = Vec::with_capacity(targets.len());
    let mut vectors: BTreeMap<u64, Vec<(u32, u32)>> = BTreeMap::new();
    let mut failed = 0usize;
    for FunctionEntry { name, addr, .. } in &targets {
        let t0 = Instant::now();
        let byte_address = addr.get_offset();
        let report = sign(&mut prog, &own, name, addr, own.debug);
        let seconds = t0.elapsed().as_secs_f64();
        let mut row = vec![
            ("name".to_string(), Json::Str(name.clone())),
            ("address".to_string(), hex(byte_address)),
        ];
        match report {
            Ok(report) => {
                let total: u32 = report.vector.iter().map(|(_, n)| n).sum();
                row.push(("count".into(), num(total as u64)));
                row.push(("features".into(), vector_json(&report.vector)));
                if own.debug {
                    row.push((
                        "debug".into(),
                        Json::Array(report.origins.iter().map(feature_json).collect()),
                    ));
                }
                row.push(("error".into(), Json::Null));
                vectors.insert(byte_address, report.vector);
            }
            Err(error) => {
                failed += 1;
                row.push(("count".into(), num(0)));
                row.push(("features".into(), Json::Array(Vec::new())));
                row.push(("error".into(), Json::Str(error.explain().to_string())));
            }
        }
        row.push(("seconds".into(), Json::Number(format!("{seconds:.4}"))));
        rows.push(row);
    }
    let mut context_head: Vec<(String, Json)> = Vec::new();
    if own.context > 0 {
        let t0 = Instant::now();
        let graph = CallGraph::load(&prog, &args.binary, args.slice_pref(), false)?;
        let entries: BTreeMap<u64, FunctionEntry> = prog
            .function_entries_canonical()
            .into_iter()
            .map(|e| (e.addr.get_offset(), e))
            .collect();
        let names: BTreeMap<u64, String> = entries.iter().map(|(&a, e)| (a, e.name.clone())).collect();
        let nb = Neighbourhood::build(&prog, &graph, &names);
        let graph_seconds = t0.elapsed().as_secs_f64();
        let addresses: Vec<u64> = targets.iter().map(|e| e.addr.get_offset()).collect();
        let dist = nb.within(&addresses, own.context);
        let t1 = Instant::now();
        let mut signed = 0usize;
        for f in kuna_sigcontext::to_sign(&nb, &dist) {
            if vectors.contains_key(&f) || addresses.contains(&f) {
                continue;
            }
            let Some(entry) = entries.get(&f) else { continue };
            signed += 1;
            if let Ok(report) = sign(&mut prog, &own, &entry.name, &entry.addr, false) {
                vectors.insert(f, report.vector);
            }
        }
        let neighbour_seconds = t1.elapsed().as_secs_f64();
        let context = nb.context(&dist, &vectors, own.context);
        for (row, &f) in rows.iter_mut().zip(&addresses) {
            let rounds = context.get(&f).map_or(&[][..], Vec::as_slice);
            row.push(("callees".into(), edges_json(&nb, &names, nb.callees(f))));
            row.push(("callers".into(), edges_json(&nb, &names, nb.callers(f))));
            row.push((
                "contextCount".into(),
                Json::Array(rounds.iter().map(|r| num(r.iter().map(|(_, n)| *n as u64).sum())).collect()),
            ));
            row.push(("context".into(), Json::Array(rounds.iter().map(|r| vector_json(r)).collect())));
        }
        context_head = vec![
            ("context".into(), num(own.context as u64)),
            ("graphSeconds".into(), Json::Number(format!("{graph_seconds:.4}"))),
            ("neighbours".into(), num(signed as u64)),
            ("neighbourSeconds".into(), Json::Number(format!("{neighbour_seconds:.4}"))),
        ];
    }
    let mut head: Vec<(String, Json)> = vec![
        ("schemaVersion".into(), num(SCHEMA_VERSION)),
        ("settings".into(), Json::Str(format!("0x{:x}", own.settings))),
        ("maxIter".into(), num(own.maxiter.unwrap_or(3) as u64)),
        ("loadSeconds".into(), Json::Number(format!("{load_seconds:.4}"))),
        ("seconds".into(), Json::Number(format!("{:.4}", started.elapsed().as_secs_f64()))),
        ("failed".into(), num(failed as u64)),
    ];
    head.extend(context_head);
    if let Some(report) = &bound {
        head.push(("symbols".into(), report.json()));
    }
    let rows: Vec<String> = rows.into_iter().map(|r| dumps_compact(&Json::Object(r))).collect();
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
         \x20                      [--symbols FILE] [--context N]\n\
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
         --context N    also each function's callees and callers and a context\n\
         \x20              vector hashed from what they compute, N hops out (0 to 2;\n\
         \x20              default 0); `features` stays BSim's.\n\
         --addr @FILE   one address per whitespace-separated word of FILE.\n\
         --symbols FILE Borland prototypes by address: a linker name per line and\n\
         \x20              ret=, this=, conv=, args= (docs/cli.md); callers and the\n\
         \x20              function itself are lifted under them."
    );
}
