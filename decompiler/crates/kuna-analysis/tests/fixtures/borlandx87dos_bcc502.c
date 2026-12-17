#include <stdio.h>

void twice(float value, float *destination)
{
    *destination = value + value;
}

int main(void)
{
    float result;
    twice(10.25f, &result);
    if (result != 20.5f)
        return 1;
    twice(-0.75f, &result);
    if (result != -1.5f)
        return 2;
    puts("BC502 DOS X87 OK");
    return 0;
}
