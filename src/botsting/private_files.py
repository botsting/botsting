"""Files and folders readable by this account only, from the moment they exist.

On POSIX that is the mode given when the file is created (0600, or 0700 for a folder). On Windows the mode bits do not
limit readers: a new file takes its folder's access list. So here a private file or folder is created by the Windows API
with its own protected access list already in place, one entry giving this account full control and nothing inherited,
and a file is opened with no sharing while it is written. There is no moment at which another account could open it.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path

_SID: list[str] = []


def _current_sid() -> str:
    """This account's security identifier, from its process token."""
    if _SID:
        return _SID[0]
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        raise OSError("could not read this account's security identifier")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            raise OSError("could not read this account's security identifier")
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
            raise OSError("could not read this account's security identifier")
        try:
            _SID.append(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)
    return _SID[0]


def _keeps_access_lists(path: Path) -> bool:
    """Whether the volume holding `path` stores access lists (NTFS, ReFS) and so can keep a file private."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
    ]
    volume = ctypes.create_unicode_buffer(1024)
    if not kernel32.GetVolumePathNameW(str(path.parent.resolve()), volume, 1024):
        return False
    flags = wintypes.DWORD()
    if not kernel32.GetVolumeInformationW(volume.value, None, 0, None, None, ctypes.byref(flags), None, 0):
        return False
    return bool(flags.value & 0x00000008)  # FILE_PERSISTENT_ACLS


def _create_windows(path: Path, folder: bool) -> int | None:
    """Create a file (returning a write-only descriptor) or a folder with an owner-only, protected access list."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", wintypes.LPVOID), ("bInheritHandle", wintypes.BOOL)]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.ULONG)]
    convert.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel32.CreateDirectoryW.restype = wintypes.BOOL

    if not _keeps_access_lists(path):
        raise OSError(f"the drive holding {path.parent} cannot keep a file private (no access lists, as on FAT or exFAT)")
    inherit = "OICI" if folder else ""
    descriptor = wintypes.LPVOID()
    if not convert(f"D:P(A;{inherit};FA;;;{_current_sid()})", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        if folder:
            if not kernel32.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                raise ctypes.WinError(ctypes.get_last_error())
            return None
        handle = kernel32.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)  # write, no sharing, new
        if handle is None or handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return msvcrt.open_osfhandle(handle, 0)
    finally:
        kernel32.LocalFree(descriptor)


def open_new(path: Path) -> int:
    """Create `path`, which must not exist, readable by this account only, and return a write-only descriptor."""
    if os.name == "nt":
        descriptor = _create_windows(path, folder=False)
        assert descriptor is not None
        return descriptor
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, 0o600)


def new_folder(parent: str | None, prefix: str) -> Path:
    """A new folder under `parent` (the system temp folder when None) that only this account can use."""
    if os.name != "nt":
        return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))  # 0700
    base = Path(parent or tempfile.gettempdir())
    for _ in range(100):
        path = base / f"{prefix}{secrets.token_hex(8)}"
        try:
            _create_windows(path, folder=True)
            return path
        except FileExistsError:
            continue
    raise FileExistsError(f"could not make a new folder in {base}")
