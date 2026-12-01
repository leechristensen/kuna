//! (kuna) Prototypes and conventions a caller states for many functions at once,
//! by entry address: the in-process half of `kuna signatures --symbols`.
//!
//! A declaration binds like a `prototype` assertion (pieces parked on the
//! function's symbol, the convention it names recorded for that entry, the
//! symbol retyped when the return is stated), with two differences: a function
//! symbol is declared at an entry that has none, and the return may be left
//! open, in which case only the inputs are locked and the output is recovered.
//! A convention without a declaration binds the model alone, as the analysis
//! tier's model facts do: the parameters are recovered under it.

use std::cell::RefCell;
use std::rc::Rc;

use kuna_base::address::Address;
use kuna_decomp::fspec::PrototypePieces;

use crate::assertions::{
    code_addr, data_org, lock_prototype_on_symbol, model_names, park_proto_pieces, with_semicolon,
    ProtoTarget,
};
use crate::engine::ConsoleProgram;

/// Intern the types the declarations name (`struct`, `typedef`).
pub fn declare_types(prog: &mut ConsoleProgram, text: &str) -> Result<(), String> {
    let org = data_org(prog);
    let models = model_names(prog);
    crate::grammar::parse_c(&with_semicolon(text), prog.arch().types(), org, &models, |_, _| Ok(()))
        .map_err(|e| e.explain().to_string())
}

fn entry(prog: &mut ConsoleProgram, vma: u64) -> Result<(Address, String), String> {
    let addr = code_addr(prog, vma)?;
    if let Some(name) = prog.arch().symboltab.function_display_name_across_scopes(&addr) {
        return Ok((addr, name));
    }
    let name = prog.declare_function(addr.clone(), None, 0).map_err(|e| e.explain().to_string())?;
    Ok((addr, name))
}

/// Bind the C declaration `decl` (a calling convention the loaded compiler spec
/// registers may be named in it) to the function at `vma`.  With
/// `output_known` false the declared return type is dropped: the inputs are
/// locked and the output stays to be recovered.
pub fn bind(prog: &mut ConsoleProgram, vma: u64, decl: &str, output_known: bool) -> Result<(), String> {
    let org = data_org(prog);
    let models = model_names(prog);
    let captured: RefCell<Option<(PrototypePieces, String)>> = RefCell::new(None);
    let text = format!("extern {}", with_semicolon(decl));
    crate::grammar::parse_c(&text, prog.arch().types(), org, &models, |pieces, model| {
        *captured.borrow_mut() = Some((pieces, model.to_string()));
        Ok(())
    })
    .map_err(|e| e.explain().to_string())?;
    let (mut pieces, model) = captured.into_inner().ok_or_else(|| "not a function declaration".to_string())?;
    let model = (!model.is_empty()).then(|| prog.arch().get_model(&model).cloned()).flatten();
    let (addr, name) = entry(prog, vma)?;
    if !output_known {
        pieces.outtype = None;
    }
    let target = ProtoTarget::At(addr.clone(), name);
    park_proto_pieces(prog, &target, &mut pieces);
    if let Some(m) = &model {
        prog.arch_mut().set_function_prototype_model_at(&addr, Rc::clone(m));
    }
    if pieces.outtype.is_some() {
        lock_prototype_on_symbol(prog, &target, &pieces, model.as_ref());
    }
    Ok(())
}

/// Bind each named convention alone to the function at its entry (declaring a
/// function symbol there if there is none: a caller reads the binding through
/// it); an entry
/// whose model the compiler spec does not register is returned with the reason.
pub fn bind_conventions(prog: &mut ConsoleProgram, bindings: &[(u64, &str)]) -> Vec<(u64, String)> {
    let mut refused = Vec::new();
    let mut models = (*prog.arch().loader_proto_models).clone();
    for &(vma, model) in bindings {
        let Some(m) = prog.arch().get_model(model).cloned() else {
            refused.push((vma, format!("no prototype model {model}")));
            continue;
        };
        match entry(prog, vma) {
            Ok((addr, _)) => {
                if let Some(space) = addr.get_space() {
                    models.insert((space.get_index(), addr.get_offset()), m);
                }
            }
            Err(e) => refused.push((vma, e)),
        }
    }
    prog.arch_mut().loader_proto_models = Rc::new(models);
    refused
}
