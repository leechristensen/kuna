//! (kuna) Where each signature feature comes from: the feature vector of one
//! function together with, per feature, the Varnode, block or COPY set it hashes,
//! described in terms a reader can find in the listing (the address of the
//! defining op, the op, a short rendering of the expression the hash covers).
//!
//! This is the content of Ghidra's `debugSignature` (`<varsig>` / `<blocksig>` /
//! `<copysig>`) in a form the CLI renders as JSON: the varnode's defining op
//! instead of its raw encoding, the block's address range, degree and root ops
//! instead of its index. The hashes are [`GraphSigManager`]'s, unchanged.

use std::collections::BTreeMap;

use kuna_base::error::KunaResult;
use kuna_base::space::spacetype;
use kuna_num::opcodes::OpCode;

use crate::architecture::Architecture;
use crate::context::{BlockId, OpId, VarnodeId};
use crate::funcdata::Funcdata;
use crate::signature::{GraphSigManager, SignatureKind};
use kuna_num::opcodes::get_opname;

/// One op named by its address and opcode, with its rendering.
#[derive(Debug, Clone)]
pub struct OpOrigin {
    pub address: u64,
    pub opcode: &'static str,
    pub text: String,
}

/// The basic block a block or COPY feature hashes.
#[derive(Debug, Clone)]
pub struct BlockOrigin {
    pub index: i32,
    pub start: Option<u64>,
    pub stop: Option<u64>,
    pub size_in: i32,
    pub size_out: i32,
    /// The ops that root the block's form-2 features: CALL, CALLIND, STORE,
    /// CBRANCH, BRANCHIND, RETURN.
    pub roots: Vec<OpOrigin>,
}

/// One feature and its origin.
#[derive(Debug, Clone)]
pub struct FeatureOrigin {
    pub hash: u32,
    /// `varnode`, `block` or `copy`.
    pub kind: &'static str,
    /// The defining op of a varnode feature, or the op a block feature of the
    /// second form (an op paired with its predecessor) is rooted at.
    pub op: Option<OpOrigin>,
    /// The preceding op of a block feature of the second form.
    pub prev: Option<OpOrigin>,
    pub block: Option<BlockOrigin>,
    /// The hashes of the varnode features this one's defining op reads (through
    /// COPY, CAST and INDIRECT), in input order; a varnode feature whose inputs
    /// are all present on the other side of a comparison is where a difference
    /// starts rather than one it inherits.
    pub inputs: Vec<u32>,
}

/// The features of one function.
#[derive(Debug, Clone)]
pub struct SignatureReport {
    pub settings: u32,
    /// Sorted `(hash, count)`.
    pub vector: Vec<(u32, u32)>,
    pub origins: Vec<FeatureOrigin>,
}

/// Generate the features of `fd` under `settings` (a `GraphSigManager`
/// settings word) and, with `describe`, the origin of each one, sorted by hash.
pub fn sign_function(
    arch: &Architecture,
    fd: &Funcdata,
    settings: u32,
    maxiter: Option<i32>,
    describe: bool,
) -> KunaResult<SignatureReport> {
    let mut manager = GraphSigManager::with_settings(settings)?;
    manager.initialize_from_stream(maxiter);
    manager.set_current_function(fd)?;
    manager.generate(fd);
    let mut counts: BTreeMap<u32, u32> = BTreeMap::new();
    for h in manager.get_signature_vector() {
        *counts.entry(h).or_insert(0) += 1;
    }
    let mut origins = Vec::new();
    if describe {
        let depth = maxiter.unwrap_or(3).max(1) as usize + 1;
        let mut by_vn: BTreeMap<VarnodeId, u32> = BTreeMap::new();
        for i in 0..manager.num_signatures() {
            let sig = manager.get_signature(i);
            if let SignatureKind::Varnode(vn) = sig.kind() {
                by_vn.insert(vn, sig.get_hash());
            }
        }
        for i in 0..manager.num_signatures() {
            let sig = manager.get_signature(i);
            let mut o = origin(arch, fd, sig.get_hash(), sig.kind(), depth);
            if let SignatureKind::Varnode(vn) = sig.kind() {
                o.inputs = input_features(fd, vn, &by_vn);
            }
            origins.push(o);
        }
        origins.sort_by_key(|o| o.hash);
    }
    Ok(SignatureReport { settings, vector: counts.into_iter().collect(), origins })
}

fn input_features(fd: &Funcdata, vn: VarnodeId, by_vn: &BTreeMap<VarnodeId, u32>) -> Vec<u32> {
    let Some(def) = fd.vbank().get(vn).and_then(|v| v.get_def()) else {
        return Vec::new();
    };
    let o = fd.obank().get(def).expect("input_features: stale op");
    let start = match o.code() {
        OpCode::CPUI_CALL | OpCode::CPUI_CALLIND | OpCode::CPUI_CALLOTHER | OpCode::CPUI_LOAD | OpCode::CPUI_STORE => 1,
        _ => 0,
    };
    let mut out = Vec::new();
    for i in start..o.num_input() {
        let mut cur = o.get_in(i);
        for _ in 0..16 {
            let Some(v) = cur else { break };
            if let Some(&h) = by_vn.get(&v) {
                out.push(h);
                break;
            }
            let next = fd.vbank().get(v).and_then(|x| x.get_def()).and_then(|d| fd.obank().get(d)).and_then(|d| {
                matches!(d.code(), OpCode::CPUI_COPY | OpCode::CPUI_CAST | OpCode::CPUI_INDIRECT).then(|| d.get_in(0)).flatten()
            });
            cur = next;
        }
    }
    out
}

fn origin(arch: &Architecture, fd: &Funcdata, hash: u32, kind: SignatureKind, depth: usize) -> FeatureOrigin {
    match kind {
        SignatureKind::Varnode(vn) => {
            let op = fd
                .vbank()
                .get(vn)
                .and_then(|v| v.get_def())
                .map(|d| op_origin(arch, fd, d, depth));
            FeatureOrigin { hash, kind: "varnode", op, prev: None, block: None, inputs: Vec::new() }
        }
        SignatureKind::Block { bl, op1, op2 } => FeatureOrigin {
            hash,
            kind: "block",
            op: op2.map(|o| op_origin(arch, fd, o, depth)),
            prev: op1.map(|o| op_origin(arch, fd, o, depth)),
            block: Some(block_origin(arch, fd, bl)),
            inputs: Vec::new(),
        },
        SignatureKind::Copy(bl) => FeatureOrigin {
            hash,
            kind: "copy",
            op: None,
            prev: None,
            block: Some(block_origin(arch, fd, bl)),
            inputs: Vec::new(),
        },
        SignatureKind::Generic => FeatureOrigin { hash, kind: "generic", op: None, prev: None, block: None, inputs: Vec::new() },
    }
}

fn op_origin(arch: &Architecture, fd: &Funcdata, op: OpId, depth: usize) -> OpOrigin {
    let o = fd.obank().get(op).expect("op_origin: stale op");
    OpOrigin {
        address: o.get_addr().get_offset(),
        opcode: get_opname(o.code()),
        text: render_op(arch, fd, op, depth),
    }
}

fn block_origin(arch: &Architecture, fd: &Funcdata, bl: BlockId) -> BlockOrigin {
    let arena = &fd.bblocks_ref().arena;
    let start = crate::block::block_get_start(arena, bl);
    let stop = crate::block::block_get_stop(arena, bl);
    let b = fd.bblocks_ref().block(bl);
    let roots = fd
        .bb_ops(bl)
        .into_iter()
        .filter(|&op| {
            matches!(
                fd.obank().get(op).map(|o| o.code()),
                Some(
                    OpCode::CPUI_CALL
                        | OpCode::CPUI_CALLIND
                        | OpCode::CPUI_STORE
                        | OpCode::CPUI_CBRANCH
                        | OpCode::CPUI_BRANCHIND
                        | OpCode::CPUI_RETURN
                )
            )
        })
        .map(|op| op_origin(arch, fd, op, 1))
        .collect();
    BlockOrigin {
        index: b.get_index(),
        start: (!start.is_invalid()).then(|| start.get_offset()),
        stop: (!stop.is_invalid()).then(|| stop.get_offset()),
        size_in: b.size_in(),
        size_out: b.size_out(),
        roots,
    }
}

const TEXT_LIMIT: usize = 200;

fn clip(mut s: String) -> String {
    if s.len() > TEXT_LIMIT {
        let mut cut = TEXT_LIMIT;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("..");
    }
    s
}

/// The op as a statement: `STORE( a ) = v`, `CBRANCH( c )`, `CALL 0x401000( a, b )`,
/// `RETURN( v )`, or the expression it defines.
fn render_op(arch: &Architecture, fd: &Funcdata, op: OpId, depth: usize) -> String {
    let o = fd.obank().get(op).expect("render_op: stale op");
    let input = |i: i32| o.get_in(i);
    let sub = |v: Option<VarnodeId>| v.map_or_else(|| "?".to_string(), |v| render_vn(arch, fd, v, depth));
    let text = match o.code() {
        OpCode::CPUI_STORE => format!("STORE( {} ) = {}", sub(input(1)), sub(input(2))),
        OpCode::CPUI_CBRANCH => format!("CBRANCH( {} )", sub(input(1))),
        OpCode::CPUI_BRANCHIND => format!("BRANCHIND( {} )", sub(input(0))),
        OpCode::CPUI_RETURN => {
            let vals: Vec<String> = (1..o.num_input()).map(|i| sub(input(i))).collect();
            format!("RETURN( {} )", vals.join(", "))
        }
        OpCode::CPUI_CALL | OpCode::CPUI_CALLIND | OpCode::CPUI_CALLOTHER => {
            render_expr(arch, fd, op, depth)
        }
        _ => match o.get_out() {
            Some(out) => render_vn(arch, fd, out, depth),
            None => render_expr(arch, fd, op, depth),
        },
    };
    clip(text)
}

fn render_vn(arch: &Architecture, fd: &Funcdata, vn: VarnodeId, depth: usize) -> String {
    let v = fd.vbank().get(vn).expect("render_vn: stale vn");
    if v.is_constant() {
        return constant(v.get_offset(), v.get_size());
    }
    if let Some(def) = v.get_def() {
        let o = fd.obank().get(def).expect("render_vn: stale def");
        match o.code() {
            OpCode::CPUI_COPY | OpCode::CPUI_CAST | OpCode::CPUI_INDIRECT => {
                if let Some(src) = o.get_in(0) {
                    if fd.vbank().get(src).is_some_and(|s| s.is_written() || s.is_input() || s.is_constant()) {
                        return render_vn(arch, fd, src, depth);
                    }
                }
            }
            _ => {}
        }
        if depth == 0 {
            return "..".to_string();
        }
        return render_expr(arch, fd, def, depth);
    }
    storage(arch, fd, vn)
}

fn storage(arch: &Architecture, fd: &Funcdata, vn: VarnodeId) -> String {
    let v = fd.vbank().get(vn).expect("storage: stale vn");
    let addr = v.get_addr().clone();
    let Some(space) = addr.get_space() else {
        return "?".to_string();
    };
    let off = addr.get_offset();
    if space.get_type() == spacetype::IPTR_SPACEBASE {
        let signed = off as i64 - if off >= 1 << 31 { 1 << 32 } else { 0 };
        return if signed < 0 {
            format!("{}[-0x{:x}]", space.get_name(), -signed)
        } else {
            format!("{}[0x{:x}]", space.get_name(), signed)
        };
    }
    if space.get_type() == spacetype::IPTR_PROCESSOR && space.get_name() == "ram" {
        return format!("[0x{off:08x}]");
    }
    let mut s = String::new();
    let _ = crate::funcdata_printraw::render_varnode_no_markup(&mut s, arch, &addr, v.get_size());
    s
}

fn constant(val: u64, size: i32) -> String {
    let bits = (size.clamp(1, 8) * 8) as u32;
    let masked = if bits >= 64 { val } else { val & ((1u64 << bits) - 1) };
    let neg = if bits >= 64 { 0 } else { (1u64 << bits) - masked };
    let signed = bits < 64 && masked >> (bits - 1) == 1;
    if signed && neg <= 0x1000 {
        return format!("-0x{neg:x}");
    }
    format!("0x{masked:x}")
}

fn infix(opc: OpCode) -> Option<&'static str> {
    Some(match opc {
        OpCode::CPUI_INT_ADD => "+",
        OpCode::CPUI_INT_SUB => "-",
        OpCode::CPUI_INT_MULT => "*",
        OpCode::CPUI_INT_DIV => "/",
        OpCode::CPUI_INT_SDIV => "s/",
        OpCode::CPUI_INT_REM => "%",
        OpCode::CPUI_INT_SREM => "s%",
        OpCode::CPUI_INT_AND => "&",
        OpCode::CPUI_INT_OR => "|",
        OpCode::CPUI_INT_XOR => "^",
        OpCode::CPUI_INT_LEFT => "<<",
        OpCode::CPUI_INT_RIGHT => ">>",
        OpCode::CPUI_INT_SRIGHT => "s>>",
        OpCode::CPUI_INT_EQUAL => "==",
        OpCode::CPUI_INT_NOTEQUAL => "!=",
        OpCode::CPUI_INT_LESS => "<",
        OpCode::CPUI_INT_LESSEQUAL => "<=",
        OpCode::CPUI_INT_SLESS => "s<",
        OpCode::CPUI_INT_SLESSEQUAL => "s<=",
        OpCode::CPUI_BOOL_AND => "&&",
        OpCode::CPUI_BOOL_OR => "||",
        OpCode::CPUI_BOOL_XOR => "^^",
        OpCode::CPUI_FLOAT_ADD => "f+",
        OpCode::CPUI_FLOAT_SUB => "f-",
        OpCode::CPUI_FLOAT_MULT => "f*",
        OpCode::CPUI_FLOAT_DIV => "f/",
        OpCode::CPUI_FLOAT_EQUAL => "f==",
        OpCode::CPUI_FLOAT_NOTEQUAL => "f!=",
        OpCode::CPUI_FLOAT_LESS => "f<",
        OpCode::CPUI_FLOAT_LESSEQUAL => "f<=",
        _ => return None,
    })
}

/// The expression `op` computes, its inputs rendered `depth - 1` deep.
fn render_expr(arch: &Architecture, fd: &Funcdata, op: OpId, depth: usize) -> String {
    let o = fd.obank().get(op).expect("render_expr: stale op");
    let opc = o.code();
    let d = depth.saturating_sub(1);
    let arg = |i: i32| -> String {
        match o.get_in(i) {
            Some(v) => {
                let s = render_vn(arch, fd, v, d);
                let nested = fd
                    .vbank()
                    .get(v)
                    .and_then(|x| x.get_def())
                    .and_then(|def| fd.obank().get(def))
                    .is_some_and(|def| infix(def.code()).is_some());
                if nested && s != ".." { format!("({s})") } else { s }
            }
            None => "?".to_string(),
        }
    };
    let args = |from: i32| -> String {
        (from..o.num_input()).map(&arg).collect::<Vec<_>>().join(", ")
    };
    match opc {
        OpCode::CPUI_LOAD => {
            let size = o.get_out().and_then(|v| fd.vbank().get(v)).map_or(4, |v| v.get_size());
            if size == 4 {
                format!("LOAD( {} )", arg(1))
            } else {
                format!("LOAD:{size}( {} )", arg(1))
            }
        }
        OpCode::CPUI_CALL => {
            let target = fd
                .get_call_specs_index(op)
                .map(|i| fd.get_call_specs(i).get_entry_address().clone())
                .filter(|a| !a.is_invalid())
                .map(|a| format!("0x{:08x}", a.get_offset()))
                .or_else(|| {
                    o.get_in(0)
                        .and_then(|v| fd.vbank().get(v))
                        .filter(|v| v.get_space().get_type() != spacetype::IPTR_FSPEC)
                        .map(|v| format!("0x{:08x}", v.get_addr().get_offset()))
                })
                .unwrap_or_else(|| "?".into());
            format!("CALL {target}( {} )", args(1))
        }
        OpCode::CPUI_CALLIND => format!("CALLIND {}( {} )", arg(0), args(1)),
        OpCode::CPUI_CALLOTHER => format!("CALLOTHER( {} )", args(1)),
        OpCode::CPUI_MULTIEQUAL => format!("phi( {} )", args(0)),
        OpCode::CPUI_PIECE => format!("PIECE( {} )", args(0)),
        OpCode::CPUI_SUBPIECE => {
            let off = o.get_in(1).and_then(|v| fd.vbank().get(v)).map_or(0, |v| v.get_offset());
            format!("SUBPIECE( {}, {off} )", arg(0))
        }
        _ => match infix(opc) {
            Some(sym) if o.num_input() == 2 => format!("{} {sym} {}", arg(0), arg(1)),
            _ => format!("{}( {} )", get_opname(opc), args(0)),
        },
    }
}
