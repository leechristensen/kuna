// Borland vtable and switch witness: the virtual methods are reached only through
// their vtables, and dispatch() switches through an address table.
#include <stdio.h>

struct Shape {
    virtual int area(int k) = 0;
    virtual int sides() = 0;
};

struct Named {
    virtual const char *name() = 0;
};

struct Square : Shape, Named {
    int s;
    Square(int v) : s(v) {}
    int area(int k) { return s * s * k; }
    int sides() { return 4; }
    const char *name() { return "square"; }
};

struct Tri : Shape {
    int b, h;
    Tri(int x, int y) : b(x), h(y) {}
    int area(int k) { return b * h * k / 2; }
    int sides() { return 3; }
};

int dispatch(int op, int a, int b)
{
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : 0;
    case 4: return a % (b | 1);
    case 5: return a << b;
    case 6: return a >> b;
    case 7: return a ^ b;
    }
    return -1;
}

Shape *make(int n)
{
    if (n & 1)
        return new Square(n);
    return new Tri(n, n + 1);
}

int main(int argc, char **argv)
{
    Shape *s = make(argc);
    Named *nm = dynamic_cast<Named *>(s);
    int r = s->area(argc) + s->sides() + dispatch(argc, 7, 3);
    printf("%d %s\n", r, nm ? nm->name() : "?");
    return 0;
}
