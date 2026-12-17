# SQ4: Hand-Me-Down

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026 sidequest  
**Difficulty:** Medium  
**Category:** Windows Reverse Engineering  
**Room:** [SQ4: Hand-Me-Down](https://tryhackme.com/)

> This write-up documents the investigation and successful privilege escalation performed in the authorized TryHackMe environment. Both the user and root flags were recovered, and SYSTEM execution was explicitly verified.

## Overview

The challenge involves investigating the Timberline Device Health components on a Windows target. The attack path starts with a crash dump containing sensitive memory data, then moves through service configuration, a writable logs directory, debug-mode behavior, and an inherited process handle.

The debug tray process runs as the interactive user but holds a full-access process handle to the LocalSystem service process. By duplicating that handle into the current process and using it as the parent-process attribute when creating a new process, a command shell is spawned with the SYSTEM token.

## Challenge Details

| Property | Value |
|---|---|
| Challenge | SQ4: Hand-Me-Down |
| Platform | TryHackMe |
| Category | Windows Reverse Engineering |
| Target | `TBL-JUMP-01` |
| Target IP during this session | `10.48.153.96` |
| User account | `TBL-JUMP-01\testuser` |
| Main service | `TimberlineDHS` |
| Service account | `LocalSystem` |

## Attack Path

### 1. Locate the crash dump

The investigation identified a crash dump under the Timberline Device Health program-data directory:

```text
C:\ProgramData\Timberline Systems\Device Health\crashdumps\svchost.exe.4392.dmp
```

The dump was copied to the Kali analysis machine for offline inspection.

**Takeaway:** Crash dumps can contain sensitive process memory. Treat them as confidential artifacts and inspect them carefully.

### 2. Extract the user flag from the dump

On Kali, wide-character strings were extracted from the dump and searched for the challenge's licence-key marker:

```bash
strings -el svchost.exe.4392.dmp | grep -i -C 3 "TDHA_LICENCE_KEY"
```

This revealed the user flag:

```text
THM{cr4sh_dump5_n3v3r_f0rg3t}
```

**Takeaway:** Windows process dumps may contain Unicode strings and other memory-resident data that are not obvious when viewing the dump as raw binary.

### 3. Inspect the current user's privileges

On the Windows target, the current identity and token privileges were checked:

```powershell
whoami
whoami /priv
```

The session was running as:

```text
tbl-jump-01\testuser
```

The visible privilege listing did not show SeDebugPrivilege enabled. This helped establish that simply opening or inspecting a protected SYSTEM process would not be available through the usual debug-privilege route.

### 4. Inspect the Timberline service

The service configuration was queried:

```powershell
sc.exe qc TimberlineDHS
```

The service was configured with the following details:

| Property | Observed value |
|---|---|
| Service name | `TimberlineDHS` |
| Binary path | `C:\Windows\System32\svchost.exe -k TimberlineGroup` |
| Service account | `LocalSystem` |
| Service PID observed | `2392` |

The service's associated tray application was located at:

```text
C:\Program Files\Timberline Systems\Device Health\TimberlineHealthTray.exe
```

The `core` directory was access-restricted to the current user. The `logs` directory, however, allowed members of BUILTIN\Users read/execute and write-data access.

**Takeaway:** Service configuration, executable locations, and directory ACLs can reveal useful relationships between privileged services and lower-privileged user-accessible components.

### 5. Trigger debug mode through the log file

An empty debug log file was created in the writable logs directory:

```powershell
$log = "C:\ProgramData\Timberline Systems\Device Health\logs\TDHADEBUG.log"
New-Item -Path $log -ItemType File
```

After the file was created, the tray application relaunched in debug mode.

The new process was observed with these details:

| Property | Observed value |
|---|---|
| Process | `TimberlineHealthTray.exe` |
| PID | `1672` |
| Parent PID | `2392` |
| Command line | `"C:\Program Files\Timberline Systems\Device Health\TimberlineHealthTray.exe" /debug` |

The tray process token was checked in System Informer. It showed the interactive `testuser` account at Medium integrity. The fact that its parent was the LocalSystem service did **not** mean the tray process itself was running as SYSTEM.

**Takeaway:** Always inspect the actual process token. A privileged parent process does not automatically make its child process privileged.

### 6. Identify the inherited SYSTEM process handle

System Informer showed a handle in the debug tray process referring to the service process:

| Property | Observed value |
|---|---|
| Source process | Tray PID `1672` |
| Handle target | `svchost.exe`, PID `2392` |
| Access shown by System Informer | Full control |
| Access mask shown | `0x1fffff` |

The handle was also enumerated with Sysinternals Handle:

```powershell
& "C:\Tools\Sysinternals\handle64.exe" -a -p 1672
```

Relevant output:

```text
2D4: Process       svchost.exe(2392)
```

The handle value is hexadecimal `0x2D4`. This confirms that the debug tray process has a process handle referring to the service process.

**Takeaway:** Process handles are capabilities. Their target process and granted access rights matter; a handle held by another process may expose operations that the current user's normal token would not permit directly.

### 7. Open the tray process and duplicate its handle

The current user was able to open the tray process with `PROCESS_DUP_HANDLE` access. The handle referring to the service was then duplicated into the current PowerShell process.

The key API operations were:

- `OpenProcess(PROCESS_DUP_HANDLE, ...)` to open the debug tray process.
- `DuplicateHandle(...)` to copy the tray's handle into the current process.

The duplicate handle was reported as:

```text
FC4
```

The duplicated handle was checked with `GetProcessId` and resolved to:

```text
2392
```

PID 2392 was the LocalSystem Timberline service process. This validated that the duplicated handle referred to the intended SYSTEM process.

### 8. Create a process using the SYSTEM process as its parent

A process was created using the Windows extended startup information mechanism:

- `InitializeProcThreadAttributeList` initialized the process attribute list.
- `UpdateProcThreadAttribute` set `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (`0x00020000`) to the duplicated SYSTEM process handle.
- `CreateProcessW` launched `cmd.exe` with `EXTENDED_STARTUPINFO_PRESENT` (`0x00080000`).

The process ran:

```cmd
whoami
```

Its output was redirected to a file under `C:\Users\Public`, a location readable by the current user.

The resulting output was:

```text
nt authority\system
```

This explicitly confirmed that the newly created process was running as **NT AUTHORITY\SYSTEM**. The parent PID alone was not treated as proof; the process token identity was verified from the command output.

### 9. Locate and retrieve the root flag

The Administrator profile was enumerated:

```powershell
Get-ChildItem C:\Users -Force
```

The Administrator profile existed. An initial assumption that the flag was named `root.txt` was incorrect. Listing the Desktop through the SYSTEM-created process revealed the actual filename:

```text
C:\Users\Administrator\Desktop\flag.txt
```

The file was read through the same verified SYSTEM process-creation method. The root flag was:

```text
THM{4_d00r_k3pt_0p3n_f0r_y}
```

## Flags

| Flag | Value |
|---|---|
| User | `THM{cr4sh_dump5_n3v3r_f0rg3t}` |
| Root | `THM{4_d00r_k3pt_0p3n_f0r_y}` |

## Key Lessons

- Crash dumps can contain sensitive information, including Unicode strings.
- Use offline memory inspection tools such as `strings` to investigate dump contents.
- Inspect service configuration and service account context during Windows enumeration.
- Directory ACLs can expose writable locations that influence application behavior.
- A debug-mode child process may still run under the interactive user's token.
- Inspect process handles and granted access rather than assuming access from process ancestry.
- A process handle can be duplicated from another process when the necessary access is available.
- The `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` process attribute can affect the security context of a newly created process in this challenge.
- Verify the actual process token with `whoami`; do not treat a parent PID as proof of privilege escalation.
- Check the exact filename and location of challenge flags rather than assuming they follow a conventional naming pattern.

## Completion

Both flags were successfully recovered, and the SYSTEM token of the spawned process was explicitly verified.

**SQ4: Hand-Me-Down — completed.**

---

*Write-up by LordKraken*
