// SPDX-License-Identifier: Apache-2.0
using System;

public static class WaniPerformanceOracle
{
    public static byte[] Input(int size)
    {
        var bytes = new byte[size];
        for (int i = 0; i < size; ++i) bytes[i] = (byte)(i % 251);
        return bytes;
    }

    public static ulong Expected(int scenario, uint count)
    {
        const uint size = 1024 * 1024;
        ulong sum = 0;
        switch (scenario)
        {
            case 0: return 0;
            case 1:
                // Arithmetic in a wider type makes the modulo explicit.
                ulong state = 17;
                for (uint i = 0; i < count; ++i) state = (state * 1664525 + 1013904223) % 4294967296;
                return state;
            case 2: return (ulong)count * (count - 1) / 2;
            case 3:
                ulong multiples = (count - 1) / 3;
                return (ulong)count * (count - 1) + 3 * multiples * (multiples + 1) / 2;
            case 4:
            case 5:
            case 10:
                for (uint i = 0; i < count; ++i)
                {
                    ulong position = scenario == 5 ? ((ulong)i * 65537 + 17) % size : i % size;
                    sum += position % 251;
                }
                return sum;
            case 6:
            case 16:
            case 17: return count;
            case 7:
            case 8:
            case 9:
            case 18:
                uint block = scenario == 7 ? 64u : scenario == 9 ? 4096u : 65536u;
                for (uint i = 0; i < count; ++i)
                {
                    uint begin = (scenario == 9 ? (i * 73) % (size / block) : i % (size / block)) * block;
                    sum += Prefix(begin + block) - Prefix(begin);
                }
                return sum;
            case 11:
            case 19: return 108UL * count;
            case 12:
            case 13:
            case 14: return (ulong)(count - 1) * count * (2 * count - 1) / 6;
            case 15: return 42UL * count;
            case 20: return 64UL * count;
            case 21: return 65536UL * count;
            case 22: return (ulong)size * count;
            case 23: return count;
            default: throw new ArgumentOutOfRangeException(nameof(scenario));
        }
    }

    public static void CheckWritten(byte[] bytes, uint count, int block)
    {
        if (bytes.Length != (long)count * block) throw new Exception("Incorrect write length");
        for (int i = 0; i < bytes.Length; ++i)
            if (bytes[i] != (i % block) % 251) throw new Exception("Incorrect written content");
    }

    private static ulong Prefix(uint length)
    {
        ulong remainder = length % 251;
        return (ulong)(length / 251) * 251 * 250 / 2 + remainder * (remainder == 0 ? 0 : remainder - 1) / 2;
    }

    public static byte[] Uppercase(byte[] input)
    {
        byte[] table = new byte[256];
        for (int i = 0; i < table.Length; ++i) table[i] = (byte)i;
        for (int i = 0; i < 26; ++i) table[97 + i] = (byte)(65 + i);
        var output = new byte[input.Length];
        for (int i = 0; i < input.Length; ++i) output[i] = table[input[i]];
        return output;
    }
}
