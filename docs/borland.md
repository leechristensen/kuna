# Borland C++ support: what exists and what is open

Borland C++ 5.x, C++Builder and Delphi binaries differ from Microsoft ones in their
calling convention, their run-time type records and the layout their linker writes.
This page is the index of what kuna does about it and the list of known gaps; the
normative descriptions are in the spec chapters it points to.

## What exists

| Piece | Where | What it does |
|---|---|---|
| `borlandabi` | chapter 01 §1.2, chapter 04 (`pushorder`) | Recognizes a Borland-linked PE32 and loads `x86borland.cspec`: register arguments in EAX, EDX, ECX, stack arguments pushed first to last, floats on the stack, ST0 results. |
| Windows API imports | chapter 01 (`win32sigs`) | Bound to `__stdcall` when the default model is not; Borland's `cw32*`/`cc32*` runtime DLLs are `__cdecl`. |
| Callee model binding | chapter 04 (`protoorder`) | A callee resolved to `__stdcall` keeps it for its later callers in a whole-binary run. |
| Float-only stack arguments | chapter 04 (`pushorder`) | Unused register holes ahead of float stack arguments are not parameters. |
| `borlandcode` | chapter 01 §1.5 | Relocated code pointers become entries and walk roots; relocated `.text` tables name switch labels. |
| `borlandrtti` | chapter 01 (Borland RTTI) | Type descriptors name classes, vtables, virtual methods and destructors, and bound the descriptors' bytes. |
| `gobool` (Borland arm) | chapter 04 | One-byte results and arguments set only in AL, DL or CL lose their stale upper bytes. |
| `_ftol` helpers | chapter 01 (call fixups) | Borland's runtime `_ftol` and the `fistp dword` variant are read as casts. |

Fixtures, all built with Borland C++ 5.02 under Wine, are under
`decompiler/crates/kuna-analysis/tests/fixtures/borland*_bcc32.*` with their
provenance files; the CLI tests are `decompiler/crates/kuna-cli/tests/borland*_cli.rs`.

## Measured baseline

On a 3.5 MB Borland C++ 5.02 application whose matching source gives exact
signatures and function starts:

- exact parameter lists on a 397-function sample: 82.6% (23% under the Windows spec)
- function-start recall: `reliable` 96.8%, `fast` 79%
- calls rendered with no arguments: 3,436 of 46,144 (12,823 before the call fixes)
- functions printing a `& 0xffffff00 |` byte mask: 99 (1,457 before)
- `kuna signatures`: 200 functions in one process in 1.4 s (0.2 s load, median
  1.2 ms per function, none failed); 12 of 12 pairs of byte-identical functions at
  two addresses give one vector under `0x49` and under `0x9`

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
   them but cost 617 other calls their arguments (chapter 04, `pushorder`).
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
   the return type stays four bytes wide.
