using System;
using System.Runtime.InteropServices;

namespace Tracebolt.Installer;

// Window and callback are owned by the same WinUI thread. The caller holds the
// delegate for the window's lifetime; detach at WM_NCDESTROY before forwarding.
internal static class SessionEndGuard
{
    internal const uint QueryEndSession = 0x0011;
    internal const uint Destroy = 0x0082;
    private static readonly UIntPtr Subclass = new(0x5442u);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal delegate IntPtr WindowProcedure(IntPtr window, uint message, UIntPtr wParam,
        IntPtr lParam, UIntPtr subclass, UIntPtr reference);

    internal static bool Attach(IntPtr window, WindowProcedure callback)
    {
        try { return window != IntPtr.Zero && SetWindowSubclass(window, callback, Subclass, UIntPtr.Zero); }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException) { return false; }
    }

    internal static void Detach(IntPtr window, WindowProcedure callback) =>
        RemoveWindowSubclass(window, callback, Subclass);

    internal static IntPtr Forward(IntPtr window, uint message, UIntPtr wParam, IntPtr lParam) =>
        DefSubclassProc(window, message, wParam, lParam);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("comctl32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowSubclass(IntPtr window, WindowProcedure callback,
        UIntPtr subclass, UIntPtr reference);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("comctl32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveWindowSubclass(IntPtr window, WindowProcedure callback, UIntPtr subclass);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("comctl32.dll", ExactSpelling = true)]
    private static extern IntPtr DefSubclassProc(IntPtr window, uint message, UIntPtr wParam, IntPtr lParam);
}
