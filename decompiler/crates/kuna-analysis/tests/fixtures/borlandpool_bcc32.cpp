// Borland constant pools: a function's float and double constants follow its
// last instruction in .text, and the next function starts after them.
struct Timer {
    char running;
    double started;
};

struct Shape {
    virtual void resize(int width);
};

void Shape::resize(int)
{
}

double clockNow(Timer *t)
{
    return t->started + 1.0;
}

double elapsed(Timer *t)
{
    if (t->running)
        return clockNow(t);
    return 1e31;
}

void widen(Shape *s)
{
    s->resize(0x280);
}

float damp(float v, float k)
{
    if (v > 0.75f)
        return v * 0.125f + k;
    return v * 2.5f - k * 0.0625f;
}

int wrap(int v)
{
    return v & 0x3f;
}

int main(int argc, char **)
{
    Timer t = { argc > 1, 2.0 };
    return (int)elapsed(&t) + (int)damp((float)argc, 0.5f);
}
