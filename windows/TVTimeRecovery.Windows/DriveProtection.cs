using System.Runtime.InteropServices;

namespace TVTimeRecovery.Windows;

internal enum DriveProtectionState
{
    Unknown,
    On,
    Off,
    Encrypting,
    Suspended,
}

internal static class DriveProtection
{
    private const string PropertyName = "System.Volume.BitLockerProtection";

    // manage-bde, Get-BitLockerVolume, and the BitLocker WMI class all need administrator rights,
    // and this app never runs elevated. File Explorer reads this property for a standard user.
    internal static DriveProtectionState Read(string driveRoot)
    {
        object? item = null;
        try
        {
            if (PSGetPropertyKeyFromName(PropertyName, out var key) < 0)
                return DriveProtectionState.Unknown;
            var interfaceId = typeof(IShellItem2).GUID;
            if (SHCreateItemFromParsingName(driveRoot, IntPtr.Zero, ref interfaceId, out item) < 0 ||
                item is not IShellItem2 shellItem ||
                shellItem.GetInt32(ref key, out var value) < 0)
                return DriveProtectionState.Unknown;
            return FromPropertyValue(value);
        }
        catch (Exception error) when (error is COMException or InvalidCastException or
            DllNotFoundException or EntryPointNotFoundException)
        {
            return DriveProtectionState.Unknown;
        }
        finally
        {
            if (item is not null && Marshal.IsComObject(item)) Marshal.ReleaseComObject(item);
        }
    }

    // Only "on" counts as protected. Every value that is not listed stays unknown.
    internal static DriveProtectionState FromPropertyValue(int value) => value switch
    {
        1 => DriveProtectionState.On,
        2 => DriveProtectionState.Off,
        3 => DriveProtectionState.Encrypting,
        5 => DriveProtectionState.Suspended,
        _ => DriveProtectionState.Unknown,
    };

    // The one rule for every caller. Anything except "on" needs the person's explicit acceptance.
    internal static bool AllowsRecovery(DriveProtectionState state, bool acceptedUnprotected) =>
        state == DriveProtectionState.On || acceptedUnprotected;

    internal static string? Warning(DriveProtectionState state, bool onStartScreen = true)
    {
        var where = onStartScreen ? "when you start" : "below";
        return state switch
        {
            DriveProtectionState.On => null,
            DriveProtectionState.Off =>
                $"Someone with access to this drive could read your recovered files, including your viewing history and TV Time account data. Turn on device encryption or BitLocker in Windows Settings, or choose to continue without it {where}.",
            DriveProtectionState.Encrypting =>
                $"Windows is still encrypting this PC's drive, so someone with access to the drive could read your recovered files, including your viewing history and TV Time account data. Let it finish, or choose to continue now {where}.",
            DriveProtectionState.Suspended =>
                $"Someone with access to this drive could read your recovered files, including your viewing history and TV Time account data, while encryption is paused. Resume BitLocker protection, or choose to continue without it {where}.",
            _ =>
                $"Windows couldn't confirm that this PC's drive is encrypted. If it isn't, someone with access to the drive could read your recovered files, including your viewing history and TV Time account data. Check device encryption or BitLocker in Windows Settings, or choose to continue {where}.",
        };
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PropertyKey
    {
        public Guid FormatId;
        public uint PropertyId;
    }

    // Methods are declared in vtable order up to the one this app calls.
    [ComImport]
    [Guid("7E9FB0D3-919F-4307-AB2E-9B1860310C93")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem2
    {
        void BindToHandler(IntPtr context, ref Guid handler, ref Guid interfaceId, out IntPtr result);
        void GetParent(out IntPtr parent);
        void GetDisplayName(uint form, out IntPtr name);
        void GetAttributes(uint mask, out uint attributes);
        void Compare(IntPtr other, uint hint, out int order);
        void GetPropertyStore(uint flags, ref Guid interfaceId, out IntPtr store);
        void GetPropertyStoreWithCreateObject(
            uint flags, IntPtr createObject, ref Guid interfaceId, out IntPtr store);
        void GetPropertyStoreForKeys(
            IntPtr keys, uint count, uint flags, ref Guid interfaceId, out IntPtr store);
        void GetPropertyDescriptionList(
            ref PropertyKey type, ref Guid interfaceId, out IntPtr descriptions);
        void Update(IntPtr context);
        void GetProperty(ref PropertyKey key, IntPtr value);
        void GetClassId(ref PropertyKey key, out Guid classId);
        void GetFileTime(ref PropertyKey key, out long fileTime);
        [PreserveSig]
        int GetInt32(ref PropertyKey key, out int value);
    }

    [DllImport("propsys", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int PSGetPropertyKeyFromName(string name, out PropertyKey key);

    [DllImport("shell32", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHCreateItemFromParsingName(
        string path,
        IntPtr context,
        ref Guid interfaceId,
        [MarshalAs(UnmanagedType.Interface)] out object item);
}
