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
    assert!(auto.starts_with("long double sub_401130(void *a0,float a1,float a2)"), "{auto}");
    assert!(auto.contains("* (long double)a1 + (long double)a2;"), "{auto}");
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

#[test]
fn a_whole_run_passes_stack_arguments_to_runtime_callees() {
    let image = common::fixture("borlandcode_bcc32.exe");
    let (stdout, stderr, code) = common::run_kuna(&["decompile-all", image.as_str(), "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("decompile-all JSON");
    let main = doc["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["address"].as_u64() == Some(0x401204))
        .and_then(|f| f["code"].as_str())
        .expect("main decompiled");
    let cast_args = main
        .split_once("sub_4042a0(")
        .and_then(|(_, call)| call.split_once(");"))
        .map(|(args, _)| args)
        .expect("runtime dynamic cast call");
    assert_eq!(cast_args.split(',').count(), 5, "{main}");
    assert!(cast_args.ends_with(",Shape_typeinfo,Named_typeinfo,0"), "{main}");
    assert!(main.contains("sub_404924(s_40b0f8,"), "{main}");
}

fn bool_fixture(addr: &str, extra: &[&str]) -> String {
    let image = common::fixture("borlandbool_bcc32.exe");
    let mut args = vec!["decompile", image.as_str(), "--addr", addr];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "{stderr}");
    stdout
}

#[test]
fn a_byte_result_and_a_byte_argument_lose_their_stale_high_bytes() {
    let is_open = bool_fixture("0x401108", &[]);
    assert!(is_open.contains("return *a0;"), "{is_open}");
    let main = bool_fixture("0x401120", &[]);
    assert!(main.contains("sub_40111c(") && main.contains(",1);"), "{main}");
    assert!(!main.contains("0xffffff00"), "{main}");
    let kept = bool_fixture("0x401108", &["--option", "gobool", "off"]);
    assert!(kept.contains("0xffffff00"), "{kept}");
}

#[test]
fn the_runtime_ftol_is_a_cast() {
    let main = decompiled("0x401140", &[]);
    assert!(main.contains("(int)(long long)(long double)sub_401130("), "{main}");
    assert!(!main.contains("sub_4062dc"), "{main}");
}
