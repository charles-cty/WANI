extern "C" __declspec(noinline) void cxx_bridge(void (__cdecl* thrower)(int), int value)
{
    try {
        thrower(value);
    } catch (int) {
        throw;
    }
}
