// Borland bool results and arguments: only the low byte of the register is set.
struct Gate {
    bool open;
    int count;
};

bool isOpen(Gate *g)
{
    return g->open;
}

bool tick(Gate *g, int limit)
{
    if (g->count >= limit)
        return false;
    g->count++;
    return true;
}

void setOpen(Gate *g, bool v)
{
    g->open = v;
}

int main(int argc, char **)
{
    Gate g = { false, 0 };
    setOpen(&g, true);
    while (tick(&g, argc + 2))
        ;
    setOpen(&g, isOpen(&g) && g.count > 1);
    return g.open;
}
