/* Borland fastcall (-pr) witness: three register arguments, then stack. */
int sink;

int mix3(int a, int b, int c)
{
    return a * 3 + b * 5 - c;
}

int pick5(int a, int b, int c, int d, int e)
{
    return (a - b) * c + d * 7 - e;
}

float scale(float f, int *p, float g)
{
    return f * (float)p[1] + g;
}

int main(int argc, char **argv)
{
    float x = 2.0f;
    sink = mix3(argc, 4, 9);
    sink += pick5(argc, 2, 3, 11, 13);
    sink += (int)scale(x, &sink, 1.5f);
    return sink;
}
