typedef double (*Callback)(int);
volatile float seed = 1.25f;
volatile int sink;
float distance(float left, float right) { return left * 2.0f + right; }
double callback(int index) { return 3.5 + index; }
Callback volatile choose = callback;
int enqueue(int a, int b, int c, int d, int e, int f, int g, float cost, int h) {
    return a+b+c+d+e+f+g+h+(int)cost;
}
int expand(int *values) {
    float cost = distance(seed, 2.75f);
    float sum = (float)(choose(-1) + cost);
    return enqueue(11, 12, 13, values[0], values[1], values[2], values[3], sum, -1);
}
int staged(void) {
    asm {
        push dword ptr [seed]
        push 040300000h
        call distance
        sub esp,4
        fstp dword ptr [esp]
        push 1
        push 2
        push 3
        push 4
        mov eax,-1
        call dword ptr [choose]
        fadd dword ptr [esp+16]
        sub esp,4
        fstp dword ptr [esp]
        push -1
        mov eax,11
        mov edx,12
        mov ecx,13
        call enqueue
        add esp,4
        mov [sink],eax
    }
    return sink;
}
__int64 wide_result(double value) { return (__int64)value; }
void copy_qword(__int64 const *source, __int64 *destination) {
    asm {
        fild qword ptr [eax]
        fistp qword ptr [edx]
    }
}
long double full_stack(void) {
    asm {
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        faddp st(1),st
        faddp st(1),st
        faddp st(1),st
        faddp st(1),st
        faddp st(1),st
        faddp st(1),st
        faddp st(1),st
    }
}
/* Controls for the Delphi shapes, assembled inside a BC5.02 PE. */
int __cdecl mixed_exit(int status) {
    asm {
        fld1
        cmp status,0
        jne mixed_done
        fstp dword ptr [seed]
    mixed_done:
    }
    return status;
}
int finally_dispatch(void) {
    asm {
        fld1
        push offset resume_here
        ret
    resume_here:
        fstp st(0)
    }
    return 7;
}
__int64 __cdecl wide_cdecl(double value) { return (__int64)value; }
__int64 __stdcall wide_stdcall(double value) { return (__int64)value; }

unsigned stack_overflow(void) {
    unsigned short status;
    asm {
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fnstsw ax
        mov status,ax
    }
    return status & 0x41;
}

int main(void) {
    int values[4] = {1,2,3,4};
    unsigned short before, after;
    sink = expand(values);
    if (sink != 52 || staged() != 52) return 1;
    if (wide_result(8589934595.5) != 8589934595i64) return 2;
    if (full_stack() != 8.0L) return 3;
    {
        __int64 source = 9007199254740993i64, destination = 0;
        copy_qword(&source, &destination);
        if (source != destination) return 4;
    }
    if (wide_cdecl(8589934595.5) != 8589934595i64 ||
        wide_stdcall(8589934595.5) != 8589934595i64) return 5;
    if (mixed_exit(0) != 0 || finally_dispatch() != 7) return 6;
    asm {
        fnstsw ax
        mov before,ax
    }
    if (mixed_exit(1) != 1) return 7;
    asm {
        fnstsw ax
        mov after,ax
        fstp st(0)
        fninit
    }
    if (((before - after) & 0x3800) != 0x0800) return 8;
    if (stack_overflow() != 0x41) return 9;
    asm fninit;
    return 0;
}
