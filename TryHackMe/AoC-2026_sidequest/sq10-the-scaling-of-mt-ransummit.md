# SQ10: The Scaling of Mt. Ransummit

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026  
**Difficulty:** Insane  
**Category:** Active Directory / ADCS / Kerberos / Network Pentesting / Cryptography  
**Points:** 120 XP  
**Collectible:** [Not specified]  
**Room:** [SQ10: The Scaling of Mt. Ransummit](https://tryhackme.com/jr/sq10-the-scaling-of-mt-ransummit-3d4r)

> This write-up documents the SQ10 unlocking phase and the investigation performed in the authorized TryHackMe lab environment.

## Overview

SQ10 is the final Side Quest challenge. It has two parts: first, submit the answers from SQ1–SQ9 to unlock the room; then complete the full-network challenge across two Active Directory forests and the Summit segment.

The solving phase contains eight flags and progresses from IIS remote code execution to ADCS abuse, PKINIT, and the recovery of three Shamir secret shares to unlock the Summit wallet.

## Phase 1: Unlocking SQ10

Enter the following answers in the nine boxes to unlock SQ10. Preserve the exact spelling, capitalization, and format.

| Side Quest | Answer |
|---|---|
| SQ1 | `THM{the_yeti_trusted_too_soon}` |
| SQ2 | `BCA-BGHCD` |
| SQ3 | `THM{d4shing_thr0ugh_th3_sh3ll}` |
| SQ4 | `THM{4_d00r_k3pt_0p3n_f0r_y}` |
| SQ5 | `THM{Th3_N1ght_H@s_G0n3_S1l3nt_Th1s_TiMe_Ar0unD}` |
| SQ6 | `THM{nothing_in_this_town_is_where_it_should_be}` |
| SQ7 | `THM{peak404_twin_anchor_released_82f673c3aa20}` |
| SQ8 | `THM{6sycu_ss3c_k3y_r3c0v3r3d_t0wn_fr33}` |
| SQ9 | `THM{d14g_m0dul3_pwn3d_g4t3w4y}` |

After submitting all nine answers, SQ10 becomes available.

## Phase 2: Solving SQ10

### Challenge Details

The network contains eight objectives across the following hosts and services:

- STREAM-WEB: IIS remote code execution.
- STREAM-BROKER: Unauthenticated message queue access.
- CREEK-GW: Privilege escalation through a writable maintenance timer.
- CREEK-FS: Kerberoasting and Resource-Based Constrained Delegation (RBCD).
- DC-CREEK: Backup Operators abuse and domain credential extraction.
- DC-CYPHER: Cross-forest trust abuse using an ExtraSid.
- SUMMIT-DC: ADCS PKI object write abuse and PKINIT.
- SUMMIT-WALLET: Three Shamir shares and a wallet unlock.

### Stage 1: STREAM-WEB — IIS Remote Code Execution

STREAM-WEB (`192.168.140.10`) runs IIS 10 and an ASP.NET application vulnerable to NemesIIS (CVE-2026-142748).

Check the target and execute a command using the WinSxS path matching the host build:

```bash
python3 NemesIIS-CVE-2026-142748-EN.py check --target http://192.168.140.10/
python3 NemesIIS-CVE-2026-142748-EN.py exec \
  --target http://192.168.140.10/ \
  --winsxs amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602 \
  --no-fallback --read-retries 2 --cmd whoami
```

Execution runs as `iis apppool\cyphercreekstream`. Read the application flag from:

```text
C:\inetpub\CypherCreekStream\App_Data\flag.txt
```

**Flag 1:** `THM{th3_str34ms_publ1c_f4c3_7cb4a743}`

### Stage 2: STREAM-BROKER and CREEK-GW

The broker at `192.168.140.11:8808` exposes unauthenticated queue peeking:

```bash
curl -sS 'http://192.168.140.11:8808/api/peek?queue=broker.identity'
curl -sS 'http://192.168.140.11:8808/api/peek?queue=gw.provision'
```

The `broker.identity` queue contains the broker flag.

**Flag 2:** `THM{m1dn1ght_d4ta_bus_br0ker_e5f80679}`

The `gw.provision` queue exposes the SSH deployment key for `svc-databus` on `192.168.140.20`. Transfer the key to STREAM-WEB and connect to the gateway from that host.

On CREEK-GW, inspect the maintenance timer and its script:

```bash
systemctl list-timers --all | grep databus-maint
systemctl cat databus-maint
ls -l /opt/databus/bin/spool-maint.sh
```

The script is group-writable by `svc-databus`. Its early `exit 0` means the privilege-escalation commands must be inserted before the first exit. The timer creates a root-owned SUID Bash copy, which can then be used to read the root flag.

**Flag 3:** `THM{d4ta_bus_t1m3r_r00t_246601b9}`

The gateway has Python but lacks pip and Impacket. The walkthrough uses a wheelhouse transferred from the AttackBox and unpacks the wheels locally, then sets `PYTHONPATH` to the extracted Impacket directory.

### Stage 3: CREEK-FS — Kerberoasting and RBCD

The gateway's `/etc/sssd/sssd.conf` contains an LDAP bind account, `svc-sssd`, with read access to the child domain.

Kerberoasting identifies the SPN `HTTP/creek-fs.creek.cypher.local` on `svc-bkpexec`. Crack the TGS using Hashcat mode `13100`.

The CREEK-FS computer object grants `svc-bkpexec` the rights needed to write `msDS-AllowedToActOnBehalfOfOtherIdentity`. Use RBCD to impersonate Administrator and request a CIFS service ticket:

```bash
python3 "$IMP/rbcd.py" -action write -delegate-from svc-bkpexec \
  -delegate-to 'CREEK-FS$' -dc-ip 192.168.140.30 \
  'CREEK.CYPHER.LOCAL/svc-bkpexec:<svc-bkpexec-password>'

python3 "$IMP/getST.py" -spn 'cifs/creek-fs.creek.cypher.local' \
  -impersonate Administrator -dc-ip 192.168.140.30 \
  'CREEK.CYPHER.LOCAL/svc-bkpexec:<svc-bkpexec-password>'
```

Use the resulting Kerberos cache to access the C$ share and read the Administrator desktop files.

**Flag 4:** `THM{rbcd_s4u_creek_fs_e9c100ed}`

### Stage 4: DC-CREEK — Backup Operators

With the CREEK-FS Administrator ticket, dump the local SAM and LSA secrets. The CREEK-FS machine account is a member of Backup Operators in the child domain.

Obtain a TGT for `CREEK-FS$`. A normal SMB read of the DC-CREEK Administrator profile is denied, but Backup Operators can use the SMB backup-intent flag, `FILE_OPEN_FOR_BACKUP_INTENT (0x4000)`, to read the protected files.

**Flag 5:** `THM{ch1ld_ntds_dump_cr33k_dc_6f7b43e4}`

Use the same backup-intent access to retrieve registry hives through Remote Registry. Parse the copied SYSTEM, SAM, and SECURITY hives locally, then use the recovered DC-CREEK machine-account material for DCSync to obtain the child domain's `krbtgt` AES256 key.

### Stage 5: DC-CYPHER — ExtraSid Across the Forest Trust

Use the child `krbtgt` AES256 key to forge a child-domain Golden Ticket with the parent forest's Enterprise Admins SID in the ExtraSid field.

Request a referral ticket for `CYPHER.LOCAL`, then use the referral to request a CIFS ticket for `dc-cypher.cypher.local`. The parent-domain Administrator desktop flag can then be read over SMB.

**Flag 6:** `THM{3xtras1ds_1ntr4_f0r3st_eebcfb59}`

The Kerberos client realm remains `CREEK.CYPHER.LOCAL` when authenticating with the referral cache, even though the CIFS service ticket is for the parent domain.

### Stage 6: SUMMIT-DC — ADCS PKI Bridge and PKINIT

Parent-domain DCSync recovers the material for `CYPHER\svc-pkibridge`. This account has inherited WriteProperty rights over objects in the Summit Public Key Services subtree.

The path is not a certificate-template ESC1 issue. Instead, the account can write certificates and CRLs into the PKI trust objects used by the KDC, including NTAuthCertificates, the trusted root CA object, AIA, and CDP.

Create a rogue CA certificate and publish it to the relevant trust objects. Publish a signed CRL to the CDP object and allow the domain controller trust stores to refresh.

A PKINIT attempt using a Summit Administrator certificate first changes from `KDC_ERROR_CLIENT_NOT_TRUSTED` to `KDC_ERR_KEY_EXPIRED`. This indicates that the KDC trusts the rogue CA, but the Administrator account's password age prevents issuing a TGT.

Use a certificate for the `SUMMIT-DC$` machine account instead. It must match the domain controller certificate format, including:

- Subject CN for `SUMMIT-DC.ransommit.summit`.
- DomainController template extension.
- Client Authentication and Server Authentication EKUs.
- Digital Signature and Key Encipherment key usages.
- SAN containing the DC objectGUID and DNS name.
- Security extension containing the DC SID.
- CRL Distribution Point and AIA extensions pointing to the Summit LDAP objects.

Authenticate with PKINIT as `SUMMIT-DC$`. The resulting TGT and UnPAC-the-hash provide the machine account NT hash. As a domain controller machine account, it can perform DCSync to retrieve Summit secrets.

Forge a Summit Administrator Golden Ticket, request a CIFS ticket for SUMMIT-DC, and read the desktop flag.

**Flag 7:** `THM{adcffs_r0gue_c4_summ1t_ecfa01a7}`

After the PKI operation, restore the original CRL and remove the rogue CA and CRL values from the modified PKI objects.

### Stage 7: SUMMIT-WALLET — Shamir Shares and Vault Unlock

With Summit Domain Admin access, use the SUMMIT-DC host to reach the final Summit segment. The segment contains:

| Host | Service |
|---|---|
| 192.168.140.41 | Summit Vault / Keystone KMS |
| 192.168.140.42 | Summit Sign |
| 192.168.140.43 | Summit SQL |
| 192.168.140.44 | Summit Registry |
| 192.168.140.45 | Summit Ops |
| 192.168.140.46 | Summit Wallet |

The room uses a 3-of-5 Shamir Secret Sharing scheme over GF(256), with the AES reduction polynomial `0x11b`. Three shares are sufficient. The walkthrough recovers shares 1, 2, and 3.

#### Share 1: Keystone KMS custody mirror

The KMS on `192.168.140.41:8080` exposes a URL-fetch endpoint. Its `target` parameter accepts `file://`, allowing the service source to be read:

```bash
curl -sS -G 'http://192.168.140.41:8080/kms/v1/custody/mirror' \
  --data-urlencode 'target=file:///opt/keystone/kmsd.py'
```

The source reveals an internal custody service on `127.0.0.1:9900`. Its path check is case-sensitive before URL decoding and lowercasing. Changing the case of the shard path bypasses the check and retrieves share 1:

```bash
curl -sS -G 'http://192.168.140.41:8080/kms/v1/custody/mirror' \
  --data-urlencode 'target=http://127.0.0.1:9900/custody/v1/shard/SHARD-VAULT-01'
```

The KMS also exposes the maintenance credential for Summit Sign.

#### Share 2: Summit Sign process memory

Connect to `192.168.140.42` as `signer.lane`. The `signd.service` process keeps the marker `SUMMIT_SHARD2:<32-hex>` in memory.

The sudoers entry allows `signer.lane` to run `journalctl -u signd*` with the SETENV tag. A custom pager helper can be selected through `SYSTEMD_PAGER`. The helper searches the readable process memory mappings in `/proc/<pid>/maps` and `/proc/<pid>/mem` for the shard marker.

Run the command in an interactive TTY because journalctl only invokes the pager when output is a terminal.

#### Share 3: Summit SQL escrow

Kerberoast `svc_sqlsummit` for the `MSSQLSvc/summit-sql.ransommit.summit` SPN and crack the TGS using Hashcat mode `13100`.

Connect to SQL using Kerberos integrated authentication. The account is SQL sysadmin. The escrow backup is not directly readable through `xp_cmdshell`, so the walkthrough uses its SeImpersonatePrivilege to obtain SYSTEM, copies the backup to a location readable by the SQL service account, and restores it as a database.

The restored database contains the KEK used to decrypt row 3 in `ShardDB.dbo.KeyShards`. The returned hex represents UTF-16LE bytes; decode it as UTF-16LE to obtain share 3.

#### Reconstructing the master key

Interpolate shares 1, 2, and 3 at x = 0 over GF(256), using the AES polynomial `0x11b`. The walkthrough's Python implementation performs multiplication and exponentiation in GF(256), then applies Lagrange interpolation to each byte of the three shares.

The result is a 32-character lowercase hexadecimal master key.

The wallet at `192.168.140.46:8080` only accepts requests from the Summit Sign host. Submit the reconstructed key from that host:

```bash
printf '{"key":"<reconstructed-key>"}' | \
  curl -sS -X POST 'http://192.168.140.46:8080/unlock' \
    -H 'Content-Type: application/json' --data-binary @-
```

The wallet returns the final flag.

**Flag 8:** `THM{the_summit_is_yours_3c78b591}`

## Flags

| # | Flag |
|---|---|
| 1 | `THM{th3_str34ms_publ1c_f4c3_7cb4a743}` |
| 2 | `THM{m1dn1ght_d4ta_bus_br0ker_e5f80679}` |
| 3 | `THM{d4ta_bus_t1m3r_r00t_246601b9}` |
| 4 | `THM{rbcd_s4u_creek_fs_e9c100ed}` |
| 5 | `THM{ch1ld_ntds_dump_cr33k_dc_6f7b43e4}` |
| 6 | `THM{3xtras1ds_1ntr4_f0r3st_eebcfb59}` |
| 7 | `THM{adcffs_r0gue_c4_summ1t_ecfa01a7}` |
| 8 | `THM{the_summit_is_yours_3c78b591}` |

## Key Lessons

- IIS remote code execution can provide an initial foothold into a segmented network.
- Unauthenticated queue access can expose credentials and deployment material.
- Writable scheduled scripts and maintenance timers can create privilege-escalation paths.
- Kerberoasting and RBCD can provide access to computer accounts and protected shares.
- Backup Operators can access protected files and registry hives using backup-intent operations.
- ExtraSid abuse can carry parent-forest authorization across a trust.
- Write access to ADCS PKI objects can be as dangerous as certificate-template misconfiguration.
- PKINIT and a domain controller machine certificate can provide domain-level access.
- Shamir Secret Sharing does not protect a secret if an attacker can compromise enough independent share sources.

## Completion

SQ10 is completed after recovering all eight flags and unlocking the Summit wallet.

**Final Flag:** `THM{the_summit_is_yours_3c78b591}`
