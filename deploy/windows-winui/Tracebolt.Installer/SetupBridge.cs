using System;
using System.IO;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text.Json;

namespace Tracebolt.Installer;

internal sealed class ElevatedSetupException : UnauthorizedAccessException { }
internal sealed class CoreAccessException : UnauthorizedAccessException { }

// Developer distribution only. Never load an app-local native library from
// this unpackaged directory under an elevated administrator token.

internal sealed class SetupBridge
{
    private const string LibraryName = "Tracebolt.Setup.Core.dll";
    private const int TokenElevation = 20;
    private const int MaxRequest = 16 * 1024;
    private const int MaxResponse = 64 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly ExchangeNative _exchange;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ExchangeNative(
        [In] byte[] request, int requestLength, [Out] byte[] result, int resultCapacity);

    internal SetupBridge()
    {
        // WindowsPrincipal needs to duplicate a primary token for the role check.
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);
        if (!GetTokenInformation(identity.AccessToken, TokenElevation, out uint elevated, sizeof(uint), out uint returned) ||
            returned != sizeof(uint) || elevated > 1)
            throw new SecurityException();
        if (elevated != 0 ||
            new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new ElevatedSetupException();
        string library = Path.Combine(AppContext.BaseDirectory, LibraryName);
        // Keep the loaded Go runtime alive for the lifetime of the process.
        IntPtr module = LoadLibraryExW(library, IntPtr.Zero, 0x00000100 | 0x00000800);
        if (module == IntPtr.Zero)
        {
            // Access denied, elevation required, privilege not held, policy block.
            // None are a reason to run the development bridge as administrator.
            if (Marshal.GetLastPInvokeError() is 5 or 740 or 1314 or 1260)
                throw new CoreAccessException();
            throw new DllNotFoundException();
        }
        _exchange = Marshal.GetDelegateForFunctionPointer<ExchangeNative>(
            NativeLibrary.GetExport(module, "TBSetupExchange"));
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle token, int informationClass, out uint value, uint length, out uint returned);

    // Use only the app-local absolute load directory and System32 for the
    // dependencies of this specific library, never a process working directory.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string path, IntPtr reserved, uint flags);

    internal SetupReply Exchange<T>(T request)
    {
        byte[] input = JsonSerializer.SerializeToUtf8Bytes(request, Json);
        if (input.Length > MaxRequest)
            return new SetupReply { Code = "invalid_request" };
        byte[] output = new byte[MaxResponse];
        try
        {
            int count = _exchange(input, input.Length, output, output.Length);
            if (count <= 0 || count > output.Length)
                return new SetupReply { Code = "bridge_unavailable" };
            return JsonSerializer.Deserialize<SetupReply>(output.AsSpan(0, count), Json)
                ?? new SetupReply { Code = "bridge_unavailable" };
        }
        catch (JsonException)
        {
            return new SetupReply { Code = "bridge_unavailable" };
        }
        finally
        {
            Array.Clear(input);
        }
    }
}

internal sealed class SetupReply
{
    public bool Ok { get; init; }
    public string? Code { get; init; }
    public bool MutationEnabled { get; init; }
    public SetupState? State { get; init; }
}

internal sealed class SetupState
{
    public string Page { get; init; } = "input";
    public bool Selected { get; init; }
    public string? SelectedSource { get; init; }
    public bool ReadAdmin { get; init; }
    public SetupTrust? Trust { get; init; }
    public string? Provenance { get; init; }
    public string? Disclosure { get; init; }
    public string? HttpDisclosure { get; init; }
    public string? RenewalDisclosure { get; init; }
    public string? Operation { get; init; }
    public bool Busy { get; init; }
    public bool Attempted { get; init; }
    public bool Finished { get; init; }
    public bool CancelRequested { get; init; }
    public string[]? Progress { get; init; }
    public string? Outcome { get; init; }
    public string? Note { get; init; }
}

internal sealed class SetupTrust
{
    public string? ManagerId { get; init; }
    public string? EnrollmentOrigin { get; init; }
    public string? AgentOrigin { get; init; }
    public string[]? Fingerprints { get; init; }
    public bool HttpTest { get; init; }
    public bool AutomaticRenewal { get; init; }
    public bool AutomaticPairing { get; init; }
}
