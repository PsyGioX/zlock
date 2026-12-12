// zlock GUI — обёртка над zlock_core.dll (C-интерфейс Rust-ядра)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

// Загружаем DLL только из папки приложения — защита от подмены (DLL planting).
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]

namespace ZLock.App;

public sealed class ZLockException(string message) : Exception(message);

public sealed record ArchiveInfo(
    [property: JsonPropertyName("format")] string Format,
    [property: JsonPropertyName("factors")] string Factors,
    [property: JsonPropertyName("kdf")] string Kdf,
    [property: JsonPropertyName("pq_id")] string? PqId,
    [property: JsonPropertyName("entries")] string[] Entries,
    [property: JsonPropertyName("generic")] bool Generic = false,
    [property: JsonPropertyName("hidden")] bool Hidden = false)
{
    /// true — обычный ZIP (не архив zlock): из защиты возможен только пароль, целостность — по CRC.
    public bool NeedsHardware => Factors.Split(',').Contains("hw");
    public bool NeedsPhrase => Factors.Split(',').Contains("phrase");
    public bool NeedsPassword => Factors.Split(',').Contains("password");
    public bool NeedsKey => Factors.Split(',').Contains("pq");
}

public sealed record KeyPair(
    [property: JsonPropertyName("pub")] string Pub,
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("id")] string Id);

internal static class Native
{
    private const string Lib = "zlock_core";

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr zlock_version();

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void zlock_free(IntPtr p);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void zlock_set_language([MarshalAs(UnmanagedType.LPUTF8Str)] string lang);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int zlock_hwid(out IntPtr result);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int zlock_keygen(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string prefix, byte[]? keyPassword, int force, out IntPtr result);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int zlock_pack(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string inputs,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string output,
        uint flags,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? forHwid,
        byte[]? phrase, byte[]? password,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? recipient,
        out IntPtr result);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int zlock_info(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string archive, out IntPtr result);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int zlock_unpack(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string archive,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string dest,
        byte[]? phrase, byte[]? password,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? keyPath,
        byte[]? keyPassword,
        out IntPtr result);
}

public static class Core
{
    public const uint FlagHw = 1, FlagPhrase = 2, FlagPassword = 4, FlagAllowWeak = 8, FlagForce = 16;

    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public static string Version => Marshal.PtrToStringUTF8(Native.zlock_version()) ?? "?";

    public static void SetLanguage(string lang) => Native.zlock_set_language(lang);

    /// Секрет → UTF-8 с завершающим нулём. После вызова обязательно Wipe().
    public static byte[]? Secret(string? s)
    {
        if (string.IsNullOrEmpty(s)) return null;
        var bytes = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, 0, s.Length, bytes, 0);
        return bytes;
    }

    public static void Wipe(byte[]? b)
    {
        if (b is not null) CryptographicOperations.ZeroMemory(b);
    }

    private static string Take(int rc, IntPtr p)
    {
        var s = p == IntPtr.Zero ? "" : Marshal.PtrToStringUTF8(p) ?? "";
        if (p != IntPtr.Zero) Native.zlock_free(p);
        return rc == 0 ? s : throw new ZLockException(s);
    }

    public static string Hwid() { var rc = Native.zlock_hwid(out var p); return Take(rc, p); }

    public static KeyPair Keygen(string prefix, string password, bool force)
    {
        var pw = Secret(password);
        try { var rc = Native.zlock_keygen(prefix, pw, force ? 1 : 0, out var p); return JsonSerializer.Deserialize<KeyPair>(Take(rc, p), Json)!; }
        finally { Wipe(pw); }
    }

    public static string Pack(IEnumerable<string> inputs, string output, uint flags, string? forHwid,
                              string? phrase, string? password, string? recipientPub)
    {
        var ph = Secret(phrase); var pw = Secret(password);
        try
        {
            var rc = Native.zlock_pack(string.Join('\n', inputs), output, flags,
                string.IsNullOrWhiteSpace(forHwid) ? null : forHwid.Trim(), ph, pw, recipientPub, out var p);
            return Take(rc, p);
        }
        finally { Wipe(ph); Wipe(pw); }
    }

    public static ArchiveInfo Info(string archive)
    {
        var rc = Native.zlock_info(archive, out var p);
        return JsonSerializer.Deserialize<ArchiveInfo>(Take(rc, p), Json)!;
    }

    public static string Unpack(string archive, string dest, string? phrase, string? password,
                                string? keyPath, string? keyPassword)
    {
        var ph = Secret(phrase); var pw = Secret(password); var kp = Secret(keyPassword);
        try
        {
            var rc = Native.zlock_unpack(archive, dest, ph, pw,
                string.IsNullOrWhiteSpace(keyPath) ? null : keyPath, kp, out var p);
            return Take(rc, p);
        }
        finally { Wipe(ph); Wipe(pw); Wipe(kp); }
    }
}
