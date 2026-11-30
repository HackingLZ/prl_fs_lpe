# Parallels Tools `prl_fs.sys` (PrlMiniRdr) — Guest Local Privilege Escalation (Standard User → SYSTEM)

| | |
|---|---|
| **Component** | `prl_fs.sys` — Parallels Shared Folders mini-redirector (Windows guest kernel driver) |
| **Device** | `\Device\PrlMiniRdr`, control symlink `\??\PrlMiniRdrDN` (user-openable as `\\.\PrlMiniRdrDN`) |
| **Affected build (tested)** | Parallels Tools **27.1.0 (58756)**, prl_fs.sys 27.1.0, signed *Parallels International GmbH* |
| **Platform tested** | Windows 11 **ARM64** (10.0.22621) guest under Parallels Desktop |
| **Class** | CWE-284 Improper Access Control + CWE-59 link-following (privileged `ZwCreateFile`, no caller check) |
| **Impact** | Any standard (non-admin) guest user → **NT AUTHORITY\SYSTEM** |

> Authorized lab research. The payload is benign (it only records the loading token), but the default run is **not
> self-cleaning**: it leaves an auto-loaded `wlbsctrl.dll` in `System32` plus proof files in `C:\pesc_lab\`. The DLL
> was removed by hand, as an administrator, after the recorded lab test (see `poc/README.md` → *Cleanup*).

---

## 1. Summary

`prl_fs.sys` is the Windows-guest half of Parallels **Shared Folders** — a network mini-redirector (built on
`rdbss`/`PrlNP`) that turns guest file operations into ToolGate requests serviced by the host. In addition to the
redirector device it registers a **control device**, `\Device\PrlMiniRdr`, exposed to user mode as
`\\.\PrlMiniRdrDN`, whose security descriptor grants **read access to `Everyone`**.

One of that device's `IRP_MJ_DEVICE_CONTROL` handlers — IOCTL **`0x142000`** — takes a caller-supplied path and
performs a **kernel-mode `ZwCreateFile`** on it. Because the call runs with `PreviousMode == KernelMode`, the target
directory's ACL is **not enforced**; because no `FILE_FLAG_OPEN_REPARSE_POINT`/`OBJ_FORCE_ACCESS_CHECK` is used, the
path is taken verbatim and reparse points are followed; and there is **no check of the calling client's token**. When
the target does not already exist it is created with the **calling user as owner**, so the caller can subsequently set
the new file's DACL and **write arbitrary content**.

The create disposition is `FILE_OPEN_IF`, so this is **not an overwrite primitive**: a file that already exists is
only opened and closed, keeps its owner and DACL, and the caller's later write is access-checked normally and fails.

Net effect: **an unprivileged guest user can create an attacker-controlled file at any absent filename whose parent
directory exists**, including inside protected directories such as `C:\Windows\System32`. That protected-path
file-creation primitive converts to code execution as SYSTEM by planting a "phantom" DLL that a SYSTEM service
auto-loads.

### Tested binary

The findings above were verified against this exact driver image:

| Field | Value |
|---|---|
| **Path** | `C:\Windows\System32\drivers\prl_fs.sys` |
| **File / Product version** | `27.1.0 (58756)` — "Parallels Tools 27.1.0" |
| **File description** | Parallels Shared Folders Network Provider |
| **Original / internal name** | `prl_fs.sys` / `prl_fs` |
| **Size** | 202,848 bytes |
| **Timestamp** | 2026-10-17 19:53:18 UTC (created == last-write) |
| **SHA-256** | `84AEBAAE4EBCB25A12965154E55BA29DA0F7BEB3A3C553CCBB7D0FF5E89E0D37` |
| **SHA-1** | `83A39CA14E23AEF8F78B4818D3709E26A108E89E` |
| **MD5** | `2DFBFEDC0392F11DAC6F80560775A8F0` |
| **Authenticode** | Valid — CN=Parallels International GmbH, O=Parallels International GmbH, L=Schaffhausen, C=CH, SERIALNUMBER=CHE-113.871.039 |
| **Signer thumbprint** | `53E0A7430A45E49ED94973B08945D007553645CD` (cert NotAfter 2027-02-26) |
| **Host OS** | Windows 11 ARM64 (AARCH64), build 10.0.22621.4317 |

Service registration (`sc qc prl_fs`): `FILE_SYSTEM_DRIVER`, `START_TYPE = SYSTEM_START`, `LOAD_ORDER_GROUP =
NetworkProvider`, `DEPENDENCIES = prl_tg`, display name "Parallels Shared Folders". Metadata collected read-only via
`Get-FileHash` / `(Get-Item).VersionInfo` / `Get-AuthenticodeSignature` / `sc qc`.

---

## 2. Reachability

```
\Device\PrlMiniRdr   DACL: ...(A;;CCRC;;;WD)...        # WD = Everyone, granted read -> handle obtainable
\??\PrlMiniRdrDN  ->  \Device\PrlMiniRdr               # user-mode name: \\.\PrlMiniRdrDN
IOCTL 0x142000   ->   METHOD_BUFFERED, FILE_ANY_ACCESS # callable from a minimal (FILE_READ_DATA) handle
```

Any member of `Users`/`Authenticated Users` can `CreateFileW("\\.\PrlMiniRdrDN", FILE_READ_DATA, ...)` and issue the
IOCTL. No elevation, no special privilege.

---

## 3. Root cause (decompiled)

Dispatcher `FUN_140001bc0` (DevFcb `IRP_MJ_DEVICE_CONTROL`) routes IOCTL `0x142000`:

```c
if (uVar4 == 0x142000) {                      // IoControlCode
    uVar19 = FUN_140013010(param_1, param_1 + 0x1b);
    return (int)uVar19;
}
```

`FUN_140013010` → `FUN_140002100` builds a UNICODE_STRING straight from the IOCTL input buffer
(`+0x1c0` = length, `+0x1c8` = buffer) and calls the create helper:

```c
ulonglong FUN_140002100(longlong fcb) {
    local_20 = *(ushort *)(fcb + 0x1c0);      // InputBufferLength  (attacker)
    local_18 = *(undefined8 *)(fcb + 0x1c8);  // SystemBuffer = path (attacker)
    local_1e = local_20;
    lVar1 = FUN_140002080(&local_20);         // <-- ZwCreateFile on attacker path
    if (lVar1 != -1) { ZwClose(); FUN_140001758(...); }
    ...
}

longlong FUN_140002080(undefined8 objName) {
    local_38[0] = 0x30;                        // OBJECT_ATTRIBUTES.Length
    local_20    = 0x240;                        // Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
    uStack_28   = objName;                      // ObjectName = attacker-controlled path
    iVar1 = ZwCreateFile(&local_50,
                         0x100000,              // DesiredAccess = SYNCHRONIZE
                         local_38,              // ObjectAttributes (NO OBJ_FORCE_ACCESS_CHECK)
                         auStack_48,            // IoStatusBlock
                         0, 0x80,               // FILE_ATTRIBUTE_NORMAL
                         7,                     // ShareAccess = R|W|D
                         3,                     // CreateDisposition = FILE_OPEN_IF  (create if absent)
                         0xa0,                  // CreateOptions (NO FILE_OPEN_REPARSE_POINT)
                         0, 0);
    ...
}
```

**Three missing controls:**
1. **No caller access check / impersonation** — the handler never verifies the requesting client can create the
   target. Running at `KernelMode`, `ZwCreateFile` performs **no access check**, so the directory ACL is bypassed.
2. **No path restriction** — the path is used verbatim; it is not confined to a shared-folder root.
3. **No reparse guard** — `FILE_OPEN_REPARSE_POINT` is absent, so junctions/symlinks are followed.

Because `CreateDisposition = FILE_OPEN_IF` creates the file when absent, and the new file's **owner defaults to the
caller's token**, the caller holds the owner's implicit `READ_CONTROL`/`WRITE_DAC` on it (ownership does **not** imply
`WRITE_OWNER`). That is enough to grant itself write access and write arbitrary bytes. When the target already exists,
`FILE_OPEN_IF` opens it instead: owner and DACL are unchanged, the handler closes the handle without returning it, and
the caller gains nothing.

> Related handler (static analysis only — never triggered or confirmed under a debugger): IOCTL `0x142008`
> (`FUN_140013030`→`FUN_140002170`) passes the buffered input address (the pointer held at `RX_CONTEXT+0x1c8`) to
> `RtlInitUnicodeString` and hands the result to the same `FUN_140002080` create helper. It does **not** load a pointer
> value from attacker-controlled input bytes, so it is not an arbitrary kernel-pointer read. What the decompilation
> does support: a second route to the same `ZwCreateFile` call; a possible out-of-bounds read when the input is not
> NUL-terminated (the length comes from scanning, not from `InputBufferLength`); and use of the opened file object's
> `FsContext2` after only a 16-bit type-tag check. Not used by this PoC.

---

## 4. The primitive

```
open \\.\PrlMiniRdrDN  (Everyone-readable)
DeviceIoControl(0x142000, utf16("\??\<absent path>")) -> kernel ZwCreateFile(FILE_OPEN_IF), directory ACL bypassed,
                                                         new file owned by the caller
write content to <that path>                          -> owner can write  =>  attacker-chosen file in a protected dir
<path that already exists>                            -> opened and closed only; owner/DACL kept, no write gained
```

Verified creating and writing a new file in `C:\Windows\System32` as the non-admin user `pesc1`. The existing-file
case follows from the `FILE_OPEN_IF` disposition and the handler closing its handle; it was not separately tested.

---

## 5. Exploitation → SYSTEM

Creating files in protected directories defeats the directory ACLs that normally protect SYSTEM DLL search paths, so
the primitive pairs with any "phantom DLL" (a DLL a SYSTEM service loads **by name** that is absent by default) —
exactly the absent-file case it covers. On the tested box all of these slots were empty and plantable:

| Phantom DLL | Loaded by (SYSTEM) | Trigger |
|---|---|---|
| `C:\Windows\System32\wlbsctrl.dll` | **IKEEXT** (IKE/AuthIP) | service start / **boot** (IKEEXT is Auto) |
| `C:\Windows\System32\WptsExtensions.dll` | **Schedule** (Task Scheduler) | boot |
| `C:\Windows\System32\TSMSISrv.dll` | **SessionEnv** / TermService | service start |

PoC default plants **`wlbsctrl.dll`**. On the next boot IKEEXT loads it as SYSTEM. (For the lab we demonstrated it
immediately with an admin-initiated `IKEEXT` restart, which stands in for the natural boot trigger — the escalation
itself, planting the DLL, is done entirely as the unprivileged user.)

### Proof (`evidence/SYSTEM_PROOF.txt`, written by the payload when IKEEXT loaded it)
```
prl_fs LPE proof
  pid=6164
  token-SID=S-1-5-18   (S-1-5-18 == NT AUTHORITY\SYSTEM)
  host-image=C:\Windows\system32\svchost.exe
```
`evidence/system_whoami.txt` additionally shows a `whoami /all` captured as `NT AUTHORITY\SYSTEM`.

### Cleanup after the recorded test
The PoC does not remove what it plants. Left alone, `wlbsctrl.dll` is loaded as SYSTEM at every IKEEXT start. After
the recorded lab test the planted DLL was deleted and IKEEXT restarted, both as an administrator — once IKEEXT has
loaded the DLL, the service must be stopped before the file can be removed. The lab working directory `C:\pesc_lab\`
was left in place.

---

## 6. Impact

A fully unprivileged guest user obtains **attacker-controlled file creation in protected directories** and thereby
**SYSTEM code execution** inside the Windows guest. Existing protected files cannot be overwritten with it. It needs
no special privilege, works from a non-interactive (batch) logon, and leaves the host/VM boundary intact (this is
guest-local EoP, not a VM escape — though it composes with guest→host bugs).

---

## 7. Remediation (recommended to vendor)

In the `0x142000` handler (`FUN_140013010`/`FUN_140002080`):
- **Impersonate the requesting client** (`PsImpersonateClient` / open on the client's behalf) or add
  `OBJ_FORCE_ACCESS_CHECK` so the real caller's token is access-checked.
- Open with **`FILE_OPEN_REPARSE_POINT`** and verify the final path is within an authorized shared-folder root
  (canonicalize + prefix-check; reject reparse points).
- Tighten the `\Device\PrlMiniRdr` DACL so the management IOCTLs are not reachable by `Everyone`.
- Apply the same fixes to IOCTL `0x142008` (`FUN_140002170`), which reaches the same create helper. Bound its input
  string by `InputBufferLength` instead of scanning for a terminator, and confirm the opened file object belongs to
  this redirector before using its `FsContext2`.

---

## 8. Prior art / novelty

Public Parallels bugs in this area cross a **different boundary** (guest→host, or host-local) or sit in a different
component:

- CVE-2023-27326/27327/27328 — ToolGate directory-traversal / TOCTOU / XML-injection, Parallels Desktop 18.x.
- CVE-2020-8875 — an older Parallels IOCTL flaw.
- CVE-2026-90894 and CVE-2026-121754 ([ZDI-26-1040](https://www.zerodayinitiative.com/advisories/ZDI-26-1040/),
  `inittool2` link following) — host-side macOS root.
- **CVE-2024-6154** ([ZDI-24-804](https://www.zerodayinitiative.com/advisories/ZDI-24-804/)) — Toolgate heap-based
  buffer overflow: a *high-privileged* guest user gains code execution as the current user on the **host**.
- **CVE-2026-121755** ([ZDI-26-1041](https://www.zerodayinitiative.com/advisories/ZDI-26-1041/), published
  2026-11-24) — handle-based rename TOCTOU: a low-privileged guest user discloses information in the context of the
  current user on the **host**.

The last two are the closest neighbours — both start from code running in the guest — but they are adjacent, not
matching: each crosses the guest→host boundary, and neither involves the guest-side `PrlMiniRdr` control device or a
guest-local file create.

No public advisory was found for this **guest-local protected-path file create via the `PrlMiniRdr` control-device
IOCTL** on current Tools. The [Parallels Desktop Security Updates](https://kb.parallels.com/en/125013) list (last
reviewed 2026-10-20) gives identifiers without descriptions; every entry on it is marked fixed in a build no newer
than the tested 27.1.0 (58756), which is still affected. That makes novelty **plausible, not proven**: an absent
advisory is not evidence that the vendor is unaware. Confirm with Parallels and against ZDI/NVD before treating this
as a new finding.

## Files
- `poc/prlfs_lpe.c` — the exploit (protected-path create + write of an absent file; plants the phantom DLL).
- `poc/payload.c` — benign SYSTEM-proof DLL.
- `poc/build.cmd` — MSVC ARM64 build. `poc/README.md` — usage.

> Prebuilt binaries (`poc/bin/`) and captured proof (`evidence/`) are intentionally not committed; build from source
> with `poc/build.cmd` on a VS 2022 ARM64 toolchain.
