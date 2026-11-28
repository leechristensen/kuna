//! A PE that Borland's linker built loads under the Borland compiler spec (option
//! `borlandabi`): its register arguments are parameters, its stack arguments read
//! first to last, and a float result survives. `off` is the Windows reading.

use crate::common;

const MIX3: &str = "0x401108";
const PICK5: &str = "0x401114";
const SCALE: &str = "0x401130";
const MAIN: &str = "0x401140";

fn decompiled(addr: &str, extra: &[&str]) -> String {
    let image = common::fixture("borlandabi_bcc32.exe");
    let mut args = vec!["decompile", image.as_str(), "--addr", addr];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "kuna decompile {addr} failed: {stderr}");
    stdout
}

#[test]
fn register_arguments_are_parameters() {
    let auto = decompiled(MIX3, &[]);
    assert!(auto.contains("int sub_401108(int a0,int a1,int a2)"), "{auto}");
    assert!(auto.contains("return (a0 * 3 + a1 * 5) - a2;"), "{auto}");
    let off = decompiled(MIX3, &["--option", "borlandabi", "off"]);
    assert!(off.contains("int v1; // eax"), "{off}");
}

#[test]
fn stack_arguments_read_first_to_last() {
    let auto = decompiled(PICK5, &[]);
    assert!(auto.contains("int sub_401114(int a0,int a1,int a2,int a3,int a4)"), "{auto}");
    assert!(auto.contains("return ((a0 - a1) * a2 + a3 * 7) - a4;"), "{auto}");
    let caller = decompiled(MAIN, &[]);
    assert!(caller.contains("sub_401108(a0,4,9)"), "{caller}");
    assert!(caller.contains("sub_401114(v1,2,3,0xb,0xd)"), "{caller}");
    let off = decompiled(PICK5, &["--option", "borlandabi", "off"]);
    assert!(off.contains("int sub_401114(int a0,int a1,int a2,int a3)"), "{off}");
}

#[test]
fn a_float_result_keeps_its_computation() {
    let auto = decompiled(SCALE, &[]);
    assert!(auto.starts_with("long double sub_401130("), "{auto}");
    assert!(auto.contains("* (long double)a3 + (long double)a4;"), "{auto}");
}

#[test]
fn windows_api_imports_keep_their_stdcall_arguments() {
    let image = common::fixture("borlandimports_bcc32.exe");
    let (out, stderr, code) = common::run_kuna(&["decompile", image.as_str(), "--addr", "0x401108"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(out.contains("(void *a0,char *a1,unsigned int a2)"), "{out}");
    assert!(out.contains("lstrlenA(a1)"), "{out}");
    assert!(out.contains("MessageBoxA(a0,a1,"), "{out}");
    assert!(out.contains("SetWindowTextA(a0,"), "{out}");
}
