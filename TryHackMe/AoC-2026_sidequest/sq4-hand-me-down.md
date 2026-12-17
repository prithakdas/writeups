# SQ4: Hand-Me-Down

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026 sidequest  
**Difficulty:** Medium  
**Category:** Windows Reverse Engineering  
**Room:** [SQ4: Hand-Me-Down](https://tryhackme.com/)

> This write-up records the investigation performed in the authorized TryHackMe environment. The user flag has been recovered. The root-flag stage is still in progress, so this is a work-in-progress record rather than a claim of full room completion.

## Overview

The challenge involves investigating the Timberline Device Health components on a Windows target. The investigation covered a crash dump, service configuration, process privileges, a debug-mode trigger, and an inherited process handle associated with a LocalSystem service.

The user flag was recovered from a Windows crash dump. Further investigation identified a debug tray process with a handle referring to the SYSTEM service process. The root-flag escalation is not yet confirmed.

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

The dump was copied to the Desktop and transferred to the Kali analysis machine for offline inspection.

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

<badge>USER FLAG RECOVERED</badge>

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

The visible privilege listing did not show SeDebugPrivilege enabled. This helped establish that simply opening or inspecting a protected SYSTEM process would not be available through the usual debug privilege route.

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

### 6. Inspect the process handle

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

The handle value is hexadecimal `0x2D4`. This confirms that the debug tray process has a process handle referring to the service process. System Informer displayed the handle's access as Full control.

**Takeaway:** Process handles are capabilities. Their target process and granted access rights matter; a handle held by another process may expose operations that the current user's normal token would not permit directly.

## Current Status

| Stage | Status |
|---|---|
| Crash dump located and transferred | Completed |
| User flag extracted | Completed |
| Timberline service configuration inspected | Completed |
| Debug log trigger identified | Completed |
| Debug tray process observed | Completed |
| Handle to LocalSystem service identified | Completed |
| Root privilege escalation | In progress |
| Root flag | Pending |

## Root Flag

The root flag has not yet been recovered. The inherited process handle is an important lead, but the exact process-creation or handle-duplication technique must be validated, and the resulting process token must be verified before documenting a successful escalation.

Do not treat the parent PID or the presence of the handle alone as proof of SYSTEM execution.

## Key Lessons

- Crash dumps can contain sensitive information, including Unicode strings.
- Use offline memory inspection tools such as `strings` to investigate dump contents.
- Inspect service configuration and service account context during Windows enumeration.
- Directory ACLs can expose writable locations that influence application behavior.
- A debug-mode child process may still run under the interactive user's token.
- Inspect process handles and granted access rather than assuming access from process ancestry.
- Verify the token of any newly created process before claiming privilege escalation.

## Completion

The user flag for **SQ4: Hand-Me-Down** has been recovered:

```text
THM{cr4sh_dump5_n3v3r_f0rg3t}
```

The root-flag stage remains in progress. This write-up will be updated with the verified escalation steps and root flag after the room is completed.

---

*Write-up by LordKraken*
