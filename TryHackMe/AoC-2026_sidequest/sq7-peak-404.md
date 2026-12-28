# SQ7: Peak 404 - Summit Not Found

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026  
**Difficulty:** Hard  
**Category:** Boot2Root / Web Exploitation / Binary Exploitation / Linux Privilege Escalation  
**Points:** 90 XP  
**Collectible:** Locking Carabiner  
**Room:** SQ7: Peak 404 - Summit Not Found

> This write-up documents the investigation of Peak 404, a cooperative Boot2Root challenge built around two interconnected paths: RED and BLUE. Progress on one path provides information required by the other. All testing was performed within the authorized TryHackMe lab environment.

## Overview

SQ7: Peak 404 - Summit Not Found is the seventh Sidequest of Advent of Cyber 2026. The challenge takes place across two paths, RED and BLUE, which contain separate but interdependent objectives.

The RED path focuses on weather and telemetry, while the BLUE path focuses on route planning and beacon aiming. Completing the challenge requires switching between both paths, collecting information from each and coordinating the final summit objective.

The challenge covers Unicode identity collisions, MD5 length extension, blind SQL injection, integer truncation, memory disclosure, symlink abuse and a PID reuse race condition.

## Challenge Details

| Property | Value |
|---|---|
| Challenge | SQ7: Peak 404 - Summit Not Found |
| Platform | TryHackMe |
| Category | Boot2Root |
| Difficulty | Hard |
| Points | 90 XP |
| Total flags | 7 |
| Participation | Solo or cooperative |
| Collectible | Locking Carabiner |

## Attack Path

### 1. Reconnaissance — Identifying the Services

I started by scanning all TCP ports on the target:

```bash
export TARGET="YOUR_TARGET_IP"

nmap -Pn -n -p- --open -T4 "$TARGET" -oN full-port-scan.txt
nmap -Pn -n -sC -sV -p <OPEN_PORTS> "$TARGET" -oN service-scan.txt
```

The environment exposed SSH, two Flask applications and several custom services.

Services were unlocked progressively, so I repeated the Nmap scan after redeeming each permit.

### 2. Base BLUE — MD5 Length Extension

The BLUE intranet used a session cookie containing:

```text
sid=<ID>&user=guest&role=viewer
```

Its MAC was generated using the vulnerable construction:

```text
MD5(secret || payload)
```

This secret-prefix construction was susceptible to an MD5 length extension attack. I appended:

```text
&role=quartermaster
```

The application accepted the last occurrence of the role parameter. After testing possible secret lengths, the successful length was 16 bytes.

The `/quartermaster` page returned a PNG containing additional data after its IEND marker. I extracted the trailing data with Python:

```python
from pathlib import Path

data = Path("permit.png").read_bytes()
marker = b"\x00\x00\x00\x00IEND\xaeB`\x82"
pos = data.find(marker)

if pos == -1:
    raise ValueError("PNG marker not found")

print(data[pos + len(marker):])
```

This revealed the BLUE base permit.

**Key finding:** MD5 length extension allowed session privilege manipulation.

### 3. Base RED — Unicode Identity Collision

The RED Permit Office restricted access based on account identity rather than role. Changing the role in the cookie did not provide access.

I registered a Unicode look-alike of the privileged account:

```text
expedition.lead
ｅｘｐｅｄｉｔｉｏｎ.ｌｅａｄ
```

Inconsistent Unicode normalisation caused the identities to collide, exposing the restricted RED incident reports.

I also discovered an undocumented endpoint:

```http
POST /mode
mode=solo
```

This enabled solo mode and allowed me to redeem the RED base permit.

**Key finding:** Inconsistent username normalisation created an identity collision.

### 4. Camp BLUE — Blind SQL Injection

After unlocking the route planner, I investigated its API through:

```text
/docs
```

The aim-reference browser also exposed a path traversal issue through the `dir` parameter:

```text
?dir=..
```

This revealed the existence of `permit-l2-blue.png`.

The main vulnerability was blind SQL injection in the GPX aggregator. Waypoint names were inserted directly into SQL queries, and the application returned different statuses depending on whether a condition was true or false.

I used these responses as a Boolean oracle. Since the aggregator processed uploads on a timed cycle, I grouped approximately 120 probes into each GPX upload.

This allowed me to extract the database schema and retrieve the station serial and enrollment secret fragment from the `stations` table. These values were required for the RED path.

**Key finding:** Blind SQL injection allowed database extraction without direct query output.

### 5. Camp RED — Integer Truncation and Heap Disclosure

The sensor service used a custom binary protocol called MST1. Its 12-byte header contained the operation, flags, payload length, sample count and station identifier.

Using the serial and enrollment secret recovered from BLUE, I authenticated with:

```text
ENROLL <serial> <token>
```

The token was calculated using HMAC-SHA256. The key had to be the hexadecimal text of the secret, not its raw bytes.

After enrolment, I ran:

```text
DIAG
```

This returned the RED Level 2 permit.

The next vulnerability was an integer truncation issue. The service multiplied the sample count by eight using a 16-bit integer:

```text
8192 * 8 = 65536
65536 mod 65536 = 0
```

The length validation therefore accepted an undersized payload. The response then attempted to return 8192 samples, causing a 64 KiB out-of-bounds memory read.

I searched the disclosed heap data for the aiming-key record and verified it against the fingerprint exposed by:

```http
GET /aim/key
```

The fingerprint was calculated using:

```text
SHA-256(key)[:4]
```

**Key finding:** Integer truncation bypassed the length check and exposed process memory.

### 6. High Camp RED — Signed Configuration and Symlink Abuse

After redeeming the Level 2 permits, I accessed the RED SSH environment as `elf-red`.

The interesting executable was:

```text
sensorctl --import
```

It ran with `engineer-red` privileges.

The application processed signed configuration files and generated `.norm` cache files inside a group-writable directory. This created a symlink vulnerability.

I redirected the normalised configuration file to the engineer's SSH authorised keys:

```bash
ln -s /home/engineer-red/.ssh/authorized_keys \
  /var/lib/sensor/templates/opkey.norm
```

I then prepared the include target with my public key and imported the signed bundle. The privileged process followed the symlink and wrote my key into `authorized_keys`, allowing me to SSH as `engineer-red`.

The configuration signing key was not stored on disk. I investigated the verification binary, traced its behaviour and reproduced its runtime key derivation in Python. Its `--verify` mode helped validate candidate keys.

### 7. High Camp BLUE — PID Reuse Race Condition

The BLUE SSH environment contained a maintenance daemon running as `engineer-blue`. It authenticated clients using their PID.

A maintenance operation could append a public key from a drop directory into the engineer's `authorized_keys`.

**Recovering the MAC key**

A supposedly deleted Git secret was still present inside an orphaned packfile. I rebuilt its index:

```bash
mkdir -p /tmp/pk/objects/pack
cp pack-*.pack /tmp/pk/objects/pack/
cd /tmp/pk

git init -q --bare .
git index-pack objects/pack/pack-*.pack
git verify-pack -v objects/pack/pack-*.idx
```

One hidden commit contained the maintenance MAC key.

**Exploiting PID reuse**

The daemon periodically created helper processes and temporarily authorised their PIDs. When a helper exited, its PID was removed from the list. Linux could then reuse that PID for another process.

I used rapid process-creation bursts to advance PID allocation and win the race before the authorised PID was removed. The maintenance hook accepted the reused PID and installed my public key.

I then connected as `engineer-blue`.

**Key finding:** The daemon treated a reusable PID as a reliable identity.

### 8. Summit — Two-Key Synchronisation

The final Key Lock required both engineers:

```text
engineer-red
engineer-blue
```

Turning one key alone failed because the operation expired while waiting for the other.

The service exposed a `SYNC` command that returned the server clock in nanoseconds. The next five-second boundary could be calculated with:

```python
ns = int(sync_reply.split()[1])
target_ns = ((ns // 5_000_000_000) + 1) * 5_000_000_000
```

I prepared both connections and synchronised the commands:

```text
TURN aurora-beacon
```

Both keys had to be turned at the same time. Once both operations succeeded, the release policy executed and the Aurora Beacon was restored.

## Flag

| # | Stage | Flag |
|---|---|---|
| 1 | RED Path Base Permit | `THM{peak404_base_red_9de94c726419}` |
| 2 | BLUE Path Base Permit | `THM{peak404_base_blue_c1d196d682ce}` |
| 3 | Camp Red Permit | `THM{peak404_camp_red_6cdb09b25060}` |
| 4 | Camp Blue Permit | `THM{peak404_camp_blue_3485b9722120}` |
| 5 | High Camp Red | `THM{peak404_red_rope_engineer_cb5df9b32072}` |
| 6 | High Camp Blue | `THM{peak404_blue_rope_engineer_e30359c97d46}` |
| 7 | The Summit | `THM{peak404_twin_anchor_released_82f673c3aa20}` |

## Key Lessons

- **MD5 Length Extension:** Secret-prefix MD5 constructions are vulnerable; use HMAC-SHA-256 for message authentication.
- **Unicode Identity Handling:** Apply consistent Unicode normalisation when validating usernames and identities.
- **SQL Injection:** Use parameterised queries instead of inserting untrusted input directly into SQL statements.
- **Integer Truncation:** Validate lengths using sufficiently wide integer types and enforce buffer boundaries.
- **Symlink Abuse:** Protect privileged file operations against symlink following and use protected cache directories.
- **PID Reuse:** Do not treat a process ID as a reliable identity; use stronger peer-authentication mechanisms.
- **Coordination:** Multi-party operations need secure, reliable synchronisation and authorisation.

## Completion

SQ7: Peak 404 - Summit Not Found involved two interconnected paths, with information from RED and BLUE required to progress through the expedition.

The challenge combined web vulnerabilities, binary protocol exploitation, memory disclosure and Linux privilege escalation. The final objective required both engineer identities to synchronise their keys and restore the Aurora Beacon.

Successfully recovered **7/7 flags**, earning 90 XP and collecting the Locking Carabiner.

**SQ7: Peak 404 - Summit Not Found — Completed.**

---

*Write-up by LordKraken*
