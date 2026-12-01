//! (kuna) `--symbols FILE`: exact prototypes from Borland C++ names, for the
//! surfaces that load through `decompile_all::load_program` (`signatures`,
//! `decompile-all`, `functions`, ...).
//!
//! One line per function: its entry address and its linker name, then optional
//! `key=value` facts the name does not carry.
//!
//! ```text
//! 0x00497b04 @WeaponArray@processQuery$qqrp8SimQuery ret=i1 this=1
//! 0x006b8d08 ___org_strcat
//! 0x00401110 ssAxisSample ret=f4 this=0 conv=fastcall args=p
//! type Point2I 8 struct
//! ```
//!
//! `ret=` is the return: `v`, `i1`, `i2`, `i4`, `i8`, `f4`, `f8`, `f10`, `p`, or
//! `sN` for a structure of N bytes. `this=1|0` says whether a member has an
//! implicit `this`. `conv=` (`fastcall`, `cdecl`, `stdcall`) and `args=` (the
//! same kinds, comma separated, `...` for a variable tail) state a parameter list
//! the name does not encode. A `type` line gives the size of a class, structure
//! or enumeration a name passes by value.
//!
//! A decorated name is parsed by `borlandunmangler`; its convention (`qqr` the
//! register convention: EAX, EDX, ECX for the arguments that fit, the rest on
//! the stack pushed left to right; `qqs` stdcall; plain `q` cdecl) and its
//! parameter list become a declaration under the compiler spec's model of that
//! name, `this` first for a member and the deletion flag after it for a
//! destructor. A structure return (`ret=sN`, whatever N) is a hidden pointer
//! passed after the declared parameters, so it is declared as one more pointer
//! parameter with the output left open: `GridBlock::howToStep(int, int, unsigned
//! short *, int)` returning 16 bytes passes the buffer fifth, a one-pointer
//! `String` returned by a member goes in EDX. A plain C name binds the cdecl
//! convention alone (its parameters are recovered), unless the runtime table
//! below declares it. A function whose list cannot be stated exactly (an unknown
//! `this`, a by-value type of unknown size, Pascal) is left as analysis finds it
//! and counted.

use std::collections::BTreeMap;

use borlandunmangler::{BorlandSymbol, CallingConvention, ImplicitThis, PrimitiveType, ScopeComponent, Signedness, SymbolEntity, SymbolName, Type};
use kuna_console::engine::ConsoleProgram;

use crate::jsonfmt::Json;

/// Borland runtime functions whose declaration the name does not complete: the
/// return of a decorated one, or the whole list of a plain C one. `None` leaves
/// the function to analysis (a helper with its own register protocol).
const RUNTIME: &[(&str, Option<&str>)] = &[
    ("@$bnew$qui", Some("p")),
    ("@$bnwa$qui", Some("p")),
    ("@$bdele$qpv", Some("v")),
    ("@$bdla$qpv", Some("v")),
    ("@__DynamicCast$qpvt1t1t1i", Some("p")),
    ("@_ftol$qv", None),
    ("___org_memset", Some("void *__cdecl f(void *,int,unsigned int)")),
    ("___org_memcpy", Some("void *__cdecl f(void *,void *,unsigned int)")),
    ("___org_strcat", Some("char *__cdecl f(char *,char *)")),
    ("___org_strcpy", Some("char *__cdecl f(char *,char *)")),
    ("___org_strlen", Some("unsigned int __cdecl f(char *)")),
    ("___org_strcmp", Some("int __cdecl f(char *,char *)")),
];

#[derive(Default)]
pub(crate) struct Table {
    lines: Vec<Line>,
    types: BTreeMap<String, (u32, bool)>,
}

struct Line {
    addr: u64,
    name: String,
    ret: Option<String>,
    this: Option<bool>,
    conv: Option<String>,
    args: Option<Vec<String>>,
}

#[derive(Default)]
pub(crate) struct Report {
    pub(crate) declared: usize,
    pub(crate) convention: usize,
    pub(crate) skipped: BTreeMap<String, usize>,
}

impl Report {
    fn skip(&mut self, why: &str) {
        *self.skipped.entry(why.to_string()).or_insert(0) += 1;
    }

    pub(crate) fn json(&self) -> Json {
        Json::Object(vec![
            ("declared".into(), Json::Number(self.declared.to_string())),
            ("convention".into(), Json::Number(self.convention.to_string())),
            (
                "skipped".into(),
                Json::Object(self.skipped.iter().map(|(k, n)| (k.clone(), Json::Number(n.to_string()))).collect()),
            ),
        ])
    }
}

fn parse_hex(text: &str) -> Option<u64> {
    let t = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    u64::from_str_radix(t, 16).ok()
}

pub(crate) fn read(path: &str) -> Result<Table, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read --symbols {path}: {e}"))?;
    let mut table = Table::default();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("--symbols {path}:{}: cannot read {line:?}", n + 1);
        let mut words = line.split_whitespace();
        let first = words.next().ok_or_else(bad)?;
        if first == "type" {
            let name = words.next().ok_or_else(bad)?;
            let size: u32 = words.next().and_then(|w| w.parse().ok()).ok_or_else(bad)?;
            let enumeration = match words.next() {
                Some("enum") => true,
                Some("struct" | "class" | "union") | None => false,
                Some(_) => return Err(bad()),
            };
            table.types.insert(name.to_string(), (size, enumeration));
            continue;
        }
        let addr = parse_hex(first).ok_or_else(bad)?;
        let name = words.next().ok_or_else(bad)?.to_string();
        let mut entry = Line { addr, name, ret: None, this: None, conv: None, args: None };
        for word in words {
            let (key, value) = word.split_once('=').ok_or_else(bad)?;
            match key {
                "ret" => entry.ret = Some(value.to_string()),
                "this" => entry.this = Some(value == "1"),
                "conv" => entry.conv = Some(value.to_string()),
                "args" => {
                    entry.args = Some(if value.is_empty() { Vec::new() } else { value.split(',').map(str::to_string).collect() })
                }
                _ => return Err(bad()),
            }
        }
        table.lines.push(entry);
    }
    Ok(table)
}

/// The C spelling of one kind token, or `None` when it has none here.
fn kind_c(kind: &str, structs: &mut BTreeMap<u32, ()>) -> Option<String> {
    Some(match kind {
        "v" => "void".into(),
        "i1" => "char".into(),
        "i2" => "short".into(),
        "i4" => "int".into(),
        "i8" => "long long".into(),
        "f4" => "float".into(),
        "f8" => "double".into(),
        "f10" => "long double".into(),
        "p" => "void *".into(),
        _ => {
            let n: u32 = kind.strip_prefix('s')?.parse().ok()?;
            structs.insert(n, ());
            format!("kuna_bs{n}")
        }
    })
}

fn model(conv: CallingConvention) -> Option<&'static str> {
    match conv {
        CallingConvention::Fastcall => Some("__fastcall"),
        CallingConvention::Cdecl => Some("__cdecl"),
        CallingConvention::Stdcall => Some("__stdcall"),
        _ => None,
    }
}

fn named(name: &[ScopeComponent]) -> Option<String> {
    let parts: Option<Vec<&str>> = name
        .iter()
        .map(|c| match c {
            ScopeComponent::Identifier { name } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    parts.map(|p| p.join("::"))
}

/// One parameter of a decorated name as C, or why it cannot be stated.
fn param_c(ty: &Type, table: &Table, structs: &mut BTreeMap<u32, ()>) -> Result<String, &'static str> {
    match ty {
        Type::Primitive { primitive } => Ok(match primitive {
            PrimitiveType::Char | PrimitiveType::Bool => "char",
            PrimitiveType::Wchar | PrimitiveType::Short => "short",
            PrimitiveType::Int | PrimitiveType::Long | PrimitiveType::Signed | PrimitiveType::Unsigned => "int",
            PrimitiveType::Float => "float",
            PrimitiveType::Double => "double",
            PrimitiveType::LongDouble => "long double",
            PrimitiveType::Int64 => "long long",
            _ => return Err("a parameter type with no C spelling"),
        }
        .to_string()),
        Type::Signedness { signedness, ty } => {
            let inner = param_c(ty, table, structs)?;
            Ok(match signedness {
                Signedness::Unsigned if !inner.contains('*') && !inner.contains("float") && !inner.contains("double") => {
                    format!("unsigned {inner}")
                }
                _ => inner,
            })
        }
        Type::Qualified { ty, .. }
        | Type::ParameterQualified { ty, .. }
        | Type::ExplicitParameter { ty, .. }
        | Type::ParameterBackReference { ty, .. } => param_c(ty, table, structs),
        Type::Pointer { .. } | Type::Reference { .. } | Type::Array { .. } | Type::Function { .. } => {
            Ok("void *".into())
        }
        Type::Named { name, .. } => {
            let key = named(name).ok_or("a by-value type of unknown size")?;
            match table.types.get(&key) {
                Some(&(size, true)) => Ok(if size == 1 { "char" } else if size == 2 { "short" } else { "int" }.into()),
                Some(&(size, false)) => {
                    structs.insert(size, ());
                    Ok(format!("kuna_bs{size}"))
                }
                None => Err("a by-value type of unknown size"),
            }
        }
        _ => Err("a parameter type with no C spelling"),
    }
}

enum Binding {
    Decl { decl: String, output_known: bool },
    Convention(&'static str),
}

fn is_c_runtime(name: &str) -> bool {
    name.starts_with("___org_")
        || (name.starts_with('_') && name[1..].starts_with(|c: char| c.is_ascii_alphabetic()))
}

fn binding(line: &Line, table: &Table, structs: &mut BTreeMap<u32, ()>) -> Result<Binding, &'static str> {
    let runtime = RUNTIME.iter().find(|(n, _)| *n == line.name).map(|(_, d)| *d);
    if runtime == Some(None) {
        return Err("a runtime helper with its own protocol");
    }
    let runtime = runtime.flatten();
    let parsed = borlandunmangler::parse(&line.name).ok();
    let decorated = match &parsed {
        Some(BorlandSymbol::Decorated(d)) => {
            let sig = match &d.entity {
                SymbolEntity::Function(sig) => Some(sig),
                SymbolEntity::EmptyPrefixWrapper { wrapped } | SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => {
                    match wrapped.as_ref() {
                        SymbolEntity::Function(sig) => Some(sig),
                        _ => None,
                    }
                }
                _ => None,
            };
            sig.map(|sig| (d, sig))
        }
        _ => None,
    };
    let ret = line.ret.as_deref().or(runtime.filter(|r| !r.contains('(')));
    let hidden = ret.is_some_and(|r| r.starts_with('s'));
    let output_known = ret.is_some() && !hidden;
    let ret_c = match ret {
        Some(r) if !hidden => kind_c(r, structs).ok_or("an unknown return kind")?,
        _ => "int".into(),
    };
    let finish = |conv: &str, mut params: Vec<String>| -> Result<Binding, &'static str> {
        if hidden {
            if params.last().is_some_and(|p| p == "...") {
                return Err("a structure return with a variable tail");
            }
            params.push("void *".into());
        }
        Ok(Binding::Decl { decl: format!("{ret_c} {conv} f({})", list(&params)), output_known })
    };
    if let Some(args) = &line.args {
        let conv = match line.conv.as_deref() {
            Some("fastcall") => "__fastcall",
            Some("cdecl") => "__cdecl",
            Some("stdcall") => "__stdcall",
            Some(_) => return Err("an unknown convention"),
            None => match decorated {
                Some((_, sig)) => model(sig.calling_convention).ok_or("a Pascal or other convention")?,
                None => return Err("args= without conv="),
            },
        };
        let mut params = Vec::new();
        if line.this == Some(true) {
            params.push("void *this".to_string());
        }
        for a in args {
            if a == "..." {
                params.push(a.clone());
                continue;
            }
            params.push(kind_c(a, structs).filter(|c| c != "void").ok_or("an unknown argument kind")?);
        }
        return finish(conv, params);
    }
    if let Some(decl) = runtime.filter(|r| r.contains('(')) {
        return Ok(Binding::Decl { decl: decl.to_string(), output_known: true });
    }
    let Some((d, sig)) = decorated else {
        return if is_c_runtime(&line.name) {
            Ok(Binding::Convention("__cdecl"))
        } else {
            Err("a name with no parameter encoding")
        };
    };
    let conv = model(sig.calling_convention).ok_or("a Pascal or other convention")?;
    let this = match line.this {
        Some(t) => t,
        None => match borlandunmangler::function_summary(parsed.as_ref().expect("decorated")).map(|s| s.implicit_this) {
            Some(ImplicitThis::Present) => true,
            Some(ImplicitThis::Absent) => false,
            _ => return Err("a member whose implicit this is not stated"),
        },
    };
    let mut params = Vec::new();
    if this {
        params.push("void *this".to_string());
        if matches!(d.name, SymbolName::Destructor) {
            params.push("int".to_string());
        }
    }
    for ty in &sig.parameters {
        if matches!(ty, Type::Primitive { primitive: PrimitiveType::Void }) && sig.parameters.len() == 1 {
            continue;
        }
        if matches!(ty, Type::Primitive { primitive: PrimitiveType::Ellipsis }) {
            continue;
        }
        params.push(param_c(ty, table, structs)?);
    }
    if sig.variadic || sig.parameters.iter().any(|t| matches!(t, Type::Primitive { primitive: PrimitiveType::Ellipsis })) {
        params.push("...".into());
    }
    finish(conv, params)
}

fn list(params: &[String]) -> String {
    if params.is_empty() { "void".into() } else { params.join(",") }
}

thread_local! {
    static LAST: std::cell::RefCell<Option<Report>> = const { std::cell::RefCell::new(None) };
}

/// What the last [`apply`] on this thread bound and left alone.
pub(crate) fn last_report() -> Option<Report> {
    LAST.with(|r| r.borrow_mut().take())
}

/// Bind every line of `table` to the loaded program.
pub(crate) fn apply(prog: &mut ConsoleProgram, table: &Table) {
    let report = bind_all(prog, table);
    LAST.with(|r| *r.borrow_mut() = Some(report));
}

fn bind_all(prog: &mut ConsoleProgram, table: &Table) -> Report {
    let mut report = Report::default();
    let mut structs = BTreeMap::new();
    let mut bound = Vec::new();
    let mut conventions = Vec::new();
    for line in &table.lines {
        match binding(line, table, &mut structs) {
            Ok(Binding::Decl { decl, output_known }) => bound.push((line.addr, decl, output_known)),
            Ok(Binding::Convention(model)) => conventions.push((line.addr, model)),
            Err(why) => report.skip(why),
        }
    }
    for size in structs.keys() {
        let text = format!("typedef struct kuna_bs{size} {{ unsigned char b[{size}]; }} kuna_bs{size}");
        if let Err(e) = kuna_console::kuna_declaredprotos::declare_types(prog, &text) {
            eprintln!("warning: --symbols: {text}: {e}");
        }
    }
    for (addr, decl, output_known) in bound {
        match kuna_console::kuna_declaredprotos::bind(prog, addr, &decl, output_known) {
            Ok(()) => report.declared += 1,
            Err(_) => report.skip("a declaration the compiler spec refused"),
        }
    }
    let refused = kuna_console::kuna_declaredprotos::bind_conventions(prog, &conventions);
    report.convention += conventions.len() - refused.len();
    for _ in refused {
        report.skip("a convention the compiler spec does not register");
    }
    report
}
