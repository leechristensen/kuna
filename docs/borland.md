# Borland C++ support: what exists and what is open

Borland C++ 5.x, C++Builder and Delphi binaries differ from Microsoft ones in their
calling convention, their run-time type records and the layout their linker writes.
This page is the index of what kuna does about it and the list of known gaps; the
normative descriptions are in the spec chapters it points to.

## What exists

| Piece | Where | What it does |
|---|---|---|
| `borlandabi` | chapter 01 §1.2, chapter 04 (`pushorder`) | Recognizes a Borland-linked PE32 and loads `x86borland.cspec`: register arguments in EAX, EDX, ECX, stack arguments pushed first to last, float results in ST0, and `__int64` results in EDX:EAX. |
| Windows API imports | chapter 01 (`win32sigs`) | Bound to `__stdcall` when the default model is not; Borland's `cw32*`/`cc32*` runtime DLLs are `__cdecl`. |
| Callee model binding | chapter 04 (`protoorder`) | A callee resolved to `__stdcall` keeps it for its later callers in a whole-binary run. |
| Float-only stack arguments | chapter 04 (`pushorder`) | Unused register holes ahead of float stack arguments are not parameters. |
| `borlandcode` | chapter 01 §1.5 | Relocated code pointers become entries and walk roots; relocated `.text` tables name switch labels; the tables and the constant pools a relocated memory operand reads are data the gap walk does not decode, and the code after a pool is the next function. |
| `borlandrtti` | chapter 01 (Borland RTTI) | Type descriptors name classes, vtables, virtual methods and destructors, and bound the descriptors' bytes. |
| `gobool` (Borland arm) | chapter 04 | One-byte results and arguments set only in AL, DL or CL lose their stale upper bytes. |
| `_ftol` helpers | chapter 01 (call fixups) | Borland's runtime `_ftol` and the `fistp dword` variant are read as casts. |
| x87 spills | chapter 06 (`calleepopframe`) | A slot allocated for an x87 store after a call keeps its original stack offset. |
| `--symbols FILE` | chapter 00 (signature query), `docs/cli.md` | Exact prototypes from Borland linker names (parsed by `borlandunmangler`), with the return, `this` and a static's list stated beside them; each function is lifted under its own and every call to it passes exactly its arguments. Structures are passed on the stack whatever their size; a structure return is a hidden pointer after the declared parameters. |

The Win32 fixtures are under
`decompiler/crates/kuna-analysis/tests/fixtures/borland*_bcc32.*` with their
Borland C++ 5.02 build commands. The `borlandx87dos_bcc502` fixture uses the
same compiler's 16-bit toolchain and TLINK to exercise the DOS x87 emulator
fixups. The CLI tests are in `borland*_cli.rs` and `dos_fpuemu_cli.rs`.

## Measured baseline

On a 3.5 MB Borland C++ 5.02 application whose matching source gives exact
signatures and function starts:

- exact parameter lists on a 397-function sample: 82.6% (23% under the Windows spec)
- function-start recall: `reliable` 96.8%, `fast` 79%
- function starts against the complete list (2026-12-12; the application's source now
  compiles to its bytes, so every function's start and size is known: 15,068 starts in
  `.text`): `kuna functions --mode reliable` lists 16,420 in 5.7 s; 14,704 of the 15,068
  are found (97.6%). Of the 1,716 others, 1,040 are the entries of `add eax,imm; jmp`
  thunk sets and 316 are import thunks and the like between functions (entries, rightly);
  360 are inside a function, 226 of them in compiled C++ and 134 in assembly library
  members. Where the start agrees, the extent is the function's own in 4,419, 1 to 3
  bytes longer (the alignment padding) in 9,056, longer by more in 1,000 and shorter in
  229. Before the constant pools were read as data (gap 9): 16,601 listed, 14,637
  found, 608 inside a function (459 in compiled C++, 149 in library members).
- calls rendered with no arguments: 3,436 of 46,144 (12,823 before the call fixes)
- functions printing a `& 0xffffff00 |` byte mask: 99 (1,457 before)
- `kuna signatures`: 200 functions in one process in 1.4 s (0.2 s load, median
  1.2 ms per function, none failed); 12 of 12 pairs of byte-identical functions at
  two addresses give one vector under `0x49` and under `0x9`
- with `--symbols` (17,905 lines from the application's state: 15,030 addresses
  with their linker names, 11,600 of them with the return and `this` from the
  objects' debug records, and 2,875 `type` lines): 13,908 prototypes declared
  and 278 C runtime names bound `__cdecl`, in about 0.15 s more load (0.33 to
  0.40 s against 0.2 s); skipped: 451 members whose `this` is not stated (template
  instances and library members without records), 383 names that encode no
  parameters and are not C runtime names, 7 by-value types of unknown size, 3
  others. The "exact parameter lists"
  line above was measured with a harness this page does not record; measured
  instead at call sites: of 1,784 direct calls in 400 sampled functions to
  callees whose debug records give the parameter list, 1,345 (75.4%) pass exactly
  that many arguments as guessed and at least 1,738 (97.4%) with `--symbols`
  (none more; the 46 counted short include renderings cut at 200 characters).
  11 of 12 byte-identical pairs give one vector; the twelfth is a constructor and
  an `operator=` whose source declares it `void`, which `--symbols` states.

## Open gaps

1. **Virtual calls are untyped.** A call through a vtable prints as
   `(**(void (**)(...))(*a0 + 0x18))(a0, ...)` although `borlandrtti` names every
   class's vtable and slots. 4,310 such calls in 1,414 functions of the measured
   application. Tried: declaring each class as a struct holding only its typed
   vptr (`C_vtbl` of `vfunc_<i>` code pointers) and hinting each method's `this`
   as `C *`. It named 843 calls (`this->vptr->vfunc_6(...)`) but the named
   struct stops `structsynth`, which defers to any named pointee, so 8,150 field
   reads became `*(int *)&this->field_0x8` gap casts; it was not kept. Only about
   15% of the calls are on `this` in a method whose class is known; the rest are
   on parameters, members and returned objects and need the class carried across
   functions.

   Related work: PR #2001 (merged 2026-12-02) types Itanium classes from the
   vtable graph, laying each class out from the loads and stores its own members
   make through `this` and sizing it from `operator delete(this, N)`, so it never
   conflicts with `structsynth`; it leaves multiple and virtual inheritance alone.
   Issue #1970 (open) asks for MSVC class recovery without RTTI and refers to a
   `kuna_msvcclasses` pass on a fork. The plan here is to port #2001's design to
   `borlandrtti`, sizing each class from its descriptor's `tpSize` and covering the second-base tables Borland emits, then to propose
   one class model shared by the three passes before carrying object classes
   across functions (a constructor's vptr store, `new` sites, `__DynamicCast`
   targets).
2. **Float arguments after a register argument at a call site.** A call to
   `scale(float, int *, float)` passes the pointer in EAX and both floats on the
   stack; when the callee is not yet resolved, `forceNoUse` ends the argument list
   at the unset EDX and the floats are dropped. Resetting it at the stack recovered
   them but cost 617 other calls their arguments (chapter 04, `pushorder`). With
   the callee's prototype bound (`--symbols`, `@scale$qqrfpif`) the call passes all
   three (`signatures_cli.rs`, `symbols_bind_borland_prototypes`); without one the
   gap stands.
3. **`(long double)` casts.** x87 arithmetic is printed at 10-byte precision, so
   float code carries about 28,000 `(long double)` casts in the measured
   application.
4. **Struct copies into locals print as loops.** `repstring` declines a `rep movs`
   whose destination is in the function's own frame; 54 functions in the measured
   application.
5. **Delphi is not split from C++.** Both load `x86borland.cspec`; Delphi's
   function-start patterns (`x86delphi_patterns.xml`) are not used. No Delphi
   sample has been measured.
6. **A byte result is still typed `unsigned int`.** `gobool` removes the mask but
   the return type stays four bytes wide. A return stated in `--symbols` (`ret=i1`)
   is one byte: the function's RETURN reads AL alone, in `signatures` as in the
   full drive, so a path that sets only AL no longer carries EAX's upper bytes.
7. **Indirect calls take whatever registers are live.** A call through a vtable
   has no prototype, and kuna passes the EAX, EDX and ECX it finds set: the vtable
   pointer the call goes through (`mov edx,[eax]; call [edx+0x5c]`) and dead
   values. Under the register convention a register holding the vtable pointer of
   the call cannot be an argument, nor can any register after it in EAX, EDX, ECX
   order; that rule is not implemented. A comparison of two functions sets such
   differences aside only when they are a register one side passes and the other
   not.
8. **A local reachable through an escaped pointer (suspected).** A stack slot
   above a local whose address is passed to a call is treated as aliased by that
   pointer (upstream `AliasChecker`), so its value passes through INDIRECTs at every
   call; whether a spill slot lands above or below such a local is the frame
   layout's choice, and two functions computing the same thing could then differ in
   their features. Seen as stack-slot values inside the phis of one function whose
   only difference is a spilled pointer; not confirmed by an experiment.
9. **Starts inside a function that are not pools or tables.** (Closed: a function's
   constant pool was walked as code.) Borland puts a function's float and double
   constants in `.text` after its last instruction, padded to a multiple of 4, and a
   switch's address table right after the `jmp [reg*4+table]` that reads it; the gap
   walk used to start functions inside both (0x4011f5, one byte into a double at
   0x4011f4) and swallow the function that follows (0x4011fc). `borlandcode` now reads
   each relocated word inside an instruction: an immediate names code, the displacement
   of a memory operand the instruction reads names a constant as wide as the operand
   (`kuna_borlandcode.rs (CodeData)`, chapter 01 §1.5). The gap walk decodes nothing
   in or through that data and probes the byte after a pool as a function on its
   validity alone. On the measured application the starts inside a compiled function's
   pool or table fell from 233 to 2 and 67 more true starts are found, at the same
   speed. What remains: 216 starts inside compiled functions that are neither (case
   arms the walk reaches only through a table, functions with early returns), and
   about 280 compiled functions not found, mostly under 16 bytes. Those looked at are
   referenced by nothing (Borland keeps every function a unit defines, so each unit's
   copy of an unnamed-namespace helper is in the image) or only by a function the gap
   walk found, whose calls are not followed; they are one to three instructions, so
   the gap walk refuses them (the three-instruction floor, a fingerprint fewer than
   four known functions share), or the zero-valued constants before them that nothing
   decoded reads as `0.0` are taken for zero fill.
