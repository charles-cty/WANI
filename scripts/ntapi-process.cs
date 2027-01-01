// SPDX-License-Identifier: Apache-2.0
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Wani
{
    public sealed class SuspendedProcess : IDisposable
    {
        private readonly SafeFileHandle process;
        private readonly SafeFileHandle thread;

        public uint Id { get; }
        public long[] StandardHandles { get; }

        private SuspendedProcess(ProcessInformation info, StartupInformation startup)
        {
            process = new SafeFileHandle(info.Process, true);
            thread = new SafeFileHandle(info.Thread, true);
            Id = info.ProcessId;
            StandardHandles = new[] { startup.Input.ToInt64(), startup.Output.ToInt64(), startup.Error.ToInt64() };
        }

        public static SuspendedProcess Start(string executable, string[] arguments, string directory,
            string inputPath, string outputPath, string errorPath)
        {
            var security = new SecurityAttributes
            {
                Size = Marshal.SizeOf<SecurityAttributes>(),
                Inherit = true
            };
            const uint genericRead = 0x80000000;
            const uint genericWrite = 0x40000000;
            const uint openExisting = 3;
            const uint createAlways = 2;
            using var input = OpenStream(inputPath, genericRead, openExisting, ref security);
            using var output = OpenStream(outputPath, genericWrite, createAlways, ref security);
            using var error = OpenStream(errorPath, genericWrite, createAlways, ref security);
            var startup = new StartupInformation
            {
                Size = Marshal.SizeOf<StartupInformation>(),
                Flags = 0x100, // STARTF_USESTDHANDLES
                Input = input.DangerousGetHandle(),
                Output = output.DangerousGetHandle(),
                Error = error.DangerousGetHandle()
            };

            var command = new StringBuilder();
            AppendArgument(command, executable);
            foreach (var argument in arguments)
            {
                command.Append(' ');
                AppendArgument(command, argument);
            }

            const uint createSuspended = 4;
            if (!CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, true, createSuspended,
                    IntPtr.Zero, directory, ref startup, out var info))
                throw new Win32Exception();
            return new SuspendedProcess(info, startup);
        }

        public void Resume()
        {
            if (ResumeThread(thread) == uint.MaxValue)
                throw new Win32Exception();
        }

        public bool Wait(uint milliseconds)
        {
            switch (WaitForSingleObject(process, milliseconds))
            {
                case 0: return true;
                case 258: return false;
                default: throw new Win32Exception();
            }
        }

        public uint ExitCode
        {
            get
            {
                if (!GetExitCodeProcess(process, out uint code))
                    throw new Win32Exception();
                return code;
            }
        }

        public void Dispose()
        {
            if (!process.IsClosed && WaitForSingleObject(process, 0) == 258)
                TerminateProcess(process, 1);
            thread.Dispose();
            process.Dispose();
        }

        private static SafeFileHandle OpenStream(string path, uint access, uint disposition,
            ref SecurityAttributes security)
        {
            const uint shareRead = 1;
            var handle = CreateFileW(path, access, shareRead, ref security, disposition, 0, IntPtr.Zero);
            if (handle.IsInvalid)
                throw new Win32Exception();
            return handle;
        }

        private static void AppendArgument(StringBuilder command, string argument)
        {
            // Quote arguments using the Windows CRT command-line rules.
            command.Append('"');
            int slashes = 0;
            foreach (char character in argument)
            {
                if (character == '\\')
                {
                    ++slashes;
                    continue;
                }
                command.Append('\\', character == '"' ? slashes * 2 + 1 : slashes);
                command.Append(character);
                slashes = 0;
            }
            command.Append('\\', slashes * 2);
            command.Append('"');
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Size;
            public IntPtr Descriptor;
            [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInformation
        {
            public int Size;
            public IntPtr Reserved, Desktop, Title;
            public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
            public short ShowWindow, ReservedSize;
            public IntPtr ReservedData, Input, Output, Error;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process, Thread;
            public uint ProcessId, ThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes,
            IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory,
            ref StartupInformation startup, out ProcessInformation info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            ref SecurityAttributes attributes, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(SafeFileHandle thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeFileHandle handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(SafeFileHandle process, out uint exitCode);

        [DllImport("kernel32.dll")]
        private static extern bool TerminateProcess(SafeFileHandle process, uint exitCode);
    }
}
