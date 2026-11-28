/* Borland register-convention caller of __stdcall Windows API imports. */
#include <windows.h>

int notify(HWND owner, const char *text, int flags)
{
    int n = lstrlenA(text);
    if (n > 0)
        return MessageBoxA(owner, text, "kuna", flags | MB_OK);
    return SetWindowTextA(owner, "empty");
}

int main(void)
{
    return notify(GetActiveWindow(), "hello", MB_ICONINFORMATION);
}
