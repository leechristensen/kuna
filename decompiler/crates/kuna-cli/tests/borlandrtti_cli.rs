//! A Borland-linked PE's type descriptors name its classes (option `borlandrtti`):
//! the vtables a constructor stores and the virtual methods in them.

use crate::common;

const MAKE: &str = "0x40118c";
const SQUARE_AREA: &str = "0x40138c";

fn decompiled(addr: &str, option: &str) -> String {
    let image = common::fixture("borlandcode_bcc32.exe");
    let (stdout, stderr, code) =
        common::run_kuna(&["decompile", image.as_str(), "--addr", addr, "--option", "borlandrtti", option]);
    assert_eq!(code, 0, "kuna decompile {addr} failed: {stderr}");
    stdout
}

#[test]
fn a_constructor_stores_named_vtables() {
    let on = decompiled(MAKE, "on");
    for vptr in ["Tri_vptr", "Square_vptr", "Square_vptr_for_Named", "Named_vptr"] {
        assert!(on.contains(&format!("= (unsigned int){vptr};")), "{vptr} missing:\n{on}");
    }
    let off = decompiled(MAKE, "off");
    assert!(!off.contains("_vptr") && off.contains("0x40b114"), "{off}");
}

#[test]
fn a_virtual_method_carries_its_class() {
    assert!(decompiled(SQUARE_AREA, "on").starts_with("int Square::vfunc_0("));
    assert!(decompiled(SQUARE_AREA, "off").starts_with("int sub_40138c("));
}
