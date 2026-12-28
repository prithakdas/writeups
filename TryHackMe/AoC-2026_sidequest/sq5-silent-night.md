# SQ5: Silent Night

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026  
**Difficulty:** Hard  
**Category:** Digital Forensics / Memory Forensics / Network Forensics  
**Points:** 120 XP  
**Collectible:** Hiking Boots  
**Room:** [SQ5: Silent Night](https://tryhackme.com/room/sq5-silent-night-h2rt6drm)

> This write-up documents the investigation of Clara Frost's laptop using memory forensics, Windows reverse engineering, network traffic analysis, RSA cryptanalysis and symmetric decryption. All techniques were performed within the authorized TryHackMe lab environment.

## Overview

SQ5: Silent Night is the fifth Sidequest of Advent of Cyber 2026. The challenge focuses on digital forensics and requires correlating evidence from two separate forensic artifacts.

The investigation revolves around Clara Frost, whose laptop appears to have executed a suspicious application associated with the Cypher Creek Supply Depot.

Two important artifacts are provided:

- \`memory.mem\` — A Windows memory image containing evidence of the suspicious process, a sideloaded DLL and an environment variable holding a session value.
- \`capture.pcapng\` — A network packet capture containing encrypted communication between Clara's laptop and the suspicious server.

The investigation involves identifying the suspicious process, examining its loaded DLLs, extracting a hidden token from memory, locating the corresponding TLS communication, recovering a weak RSA private key and decrypting the encrypted server response.

The final flag is recovered by combining the token obtained from memory with an RC4-encrypted payload extracted from the network traffic.

## Challenge Details

| Property | Value |
|---|---|
| Challenge | SQ5: Silent Night |
| Platform | TryHackMe |
| Category | Forensics |
| Difficulty | Hard |
| Points | 120 XP |
| Estimated duration | 60 minutes |
| Total flags | 1 |
| Collectible | Hiking Boots |
| Memory artifact | \`memory.mem\` |
| Network artifact | \`capture.pcapng\` |

## Attack Path

### 1. Initial Memory Forensics with Volatility 3

The first step was investigating the supplied Windows memory image.

Fortunately, Volatility 3 was already installed on the target machine, so there was no need to install additional dependencies or troubleshoot internet connectivity.

The installation was located at:

\`\`\`powershell
C:\Users\Administrator\Desktop\tools\volatility3-2.28.2
\`\`\`

Navigate to the directory and define the memory image path:

\`\`\`powershell
cd C:\Users\Administrator\Desktop\tools\volatility3-2.28.2

$mem = "C:\Users\Administrator\Desktop\artifacts\memory.mem"
\`\`\`

First, identify the operating system and inspect the memory image:

\`\`\`powershell
python vol.py -f $mem windows.info
\`\`\`

The output confirmed that the image belonged to a 64-bit Windows 10 system.

Next, I generated three important forensic reports:

\`\`\`powershell
python vol.py -f $mem windows.pstree  > C:\Users\Administrator\Desktop\pstree.txt
python vol.py -f $mem windows.cmdline > C:\Users\Administrator\Desktop\cmdline.txt
python vol.py -f $mem windows.netscan > C:\Users\Administrator\Desktop\netscan.txt
\`\`\`

These plugins provide different perspectives on system activity:

| Plugin | Purpose |
|---|---|
| \`windows.info\` | Identifies operating system and memory information |
| \`windows.pstree\` | Displays the process hierarchy |
| \`windows.cmdline\` | Extracts process command-line arguments |
| \`windows.netscan\` | Identifies network connections and associated artifacts |

**Note:** \`windows.netscan\` can take considerable time because it scans memory for network-related structures. Allow it to finish.

### 2. Identifying the Suspicious Process

With the command-line report available, I searched for processes running from unusual user directories.

\`\`\`powershell
Select-String -Path C:\Users\Administrator\Desktop\cmdline.txt -Pattern "clara|depot|Temp|AppData|Downloads"
\`\`\`

Most results belonged to legitimate applications such as OneDrive, Microsoft Edge and Copilot.

However, one entry immediately stood out:

\`\`\`text
8844  DepotView.exe  "C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe"
\`\`\`

The suspicious executable was \`DepotView.exe\`.

Its location was:

\`\`\`text
C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\
\`\`\`

I then cross-checked the process tree:

\`\`\`powershell
Select-String -Path C:\Users\Administrator\Desktop\pstree.txt -Pattern "DepotView"
\`\`\`

The parent process was \`explorer.exe\`. This indicated that the application had most likely been launched through Clara's interactive Windows session.

The suspicious process PID was:

\`\`\`text
8844
\`\`\`

### 3. Detecting DLL Sideloading

Identifying a suspicious executable is not enough to establish what it actually does. The next step was examining the DLLs associated with the process.

I generated a file scan:

\`\`\`powershell
python vol.py -f $mem windows.filescan > C:\Users\Administrator\Desktop\filescan.txt
\`\`\`

Then searched for relevant files:

\`\`\`powershell
Select-String -Path C:\Users\Administrator\Desktop\filescan.txt -Pattern "DepotView|CypherCreek"
\`\`\`

One particularly interesting result appeared:

\`\`\`text
\Users\clara.frost\AppData\Local\CypherCreek\DepotView\version.dll
\`\`\`

The file was named \`version.dll\`.

Windows applications commonly use system DLLs, and Windows DLL search-order behavior can allow an application to load a malicious DLL placed alongside its executable.

This technique is known as **DLL sideloading**.

The relevant MITRE ATT&CK technique is:

\`\`\`text
T1574.002 — DLL Side-Loading
\`\`\`

To verify whether the process had loaded the suspicious DLL, I used:

\`\`\`powershell
python vol.py -f $mem windows.dlllist --pid 8844 | findstr /i "version CypherCreek"
\`\`\`

The results showed two separate versions of the DLL:

- A fake \`version.dll\` located inside the application's directory.
- The legitimate Windows \`VERSION.dll\` located in System32.

This confirmed that \`DepotView.exe\` had loaded an additional DLL from its own application directory.

### 4. Extracting the Executable and DLL from Memory

After identifying the suspicious process and DLL, I extracted both from the memory image for further investigation.

First, create a directory for the extracted files:

\`\`\`powershell
mkdir C:\Users\Administrator\Desktop\dumps
\`\`\`

Dump the process:

\`\`\`powershell
python vol.py -f $mem -o C:\Users\Administrator\Desktop\dumps windows.pslist --pid 8844 --dump
\`\`\`

Dump its associated DLLs:

\`\`\`powershell
python vol.py -f $mem -o C:\Users\Administrator\Desktop\dumps windows.dlllist --pid 8844 --dump
\`\`\`

The extracted files were saved in:

\`\`\`text
C:\Users\Administrator\Desktop\dumps
\`\`\`

I then examined the strings inside the executable.

Windows binaries can contain both ASCII and UTF-16 strings. Therefore, examining both encodings is important.

Navigate to the dump directory:

\`\`\`powershell
cd C:\Users\Administrator\Desktop\dumps
\`\`\`

Set the executable dump filename:

\`\`\`powershell
$f = "8844.DepotView.exe.0x7ff63fd20000.dmp"
\`\`\`

Extract ASCII strings:

\`\`\`powershell
[regex]::Matches([IO.File]::ReadAllText((Resolve-Path $f), [Text.Encoding]::GetEncoding(28591)), '[\x20-\x7e]{5,}') | % Value
\`\`\`

Extract UTF-16 strings:

\`\`\`powershell
[regex]::Matches([IO.File]::ReadAllText((Resolve-Path $f), [Text.Encoding]::Unicode), '[\x20-\x7e]{5,}') | % Value
\`\`\`

The executable revealed an important server reference:

\`\`\`text
Depot server: silent-night.thm
\`\`\`

It also contained application metadata identifying:

\`\`\`text
Cypher Creek Supply Depot
\`\`\`

This hostname would become important during network traffic analysis.

### 5. Investigating the Malicious VERSION.dll

Next, I examined the extracted DLL.

The filename in this session was:

\`\`\`powershell
$f = "pid.8844.VERSION.dll.0x17b34097a00.0x7fff00690000.dmp"
\`\`\`

Extract its ASCII strings:

\`\`\`powershell
[regex]::Matches([IO.File]::ReadAllText((Resolve-Path $f), [Text.Encoding]::GetEncoding(28591)), '[\x20-\x7e]{5,}') | % Value
\`\`\`

Extract UTF-16 strings:

\`\`\`powershell
[regex]::Matches([IO.File]::ReadAllText((Resolve-Path $f), [Text.Encoding]::Unicode), '[\x20-\x7e]{5,}') | % Value
\`\`\`

Several interesting strings appeared:

\`\`\`text
DEPOT_SESSION
z=y\vm
DepotToken
\`\`\`

The DLL also contained references to Windows API functions:

\`\`\`text
LoadLibraryW
GetProcAddress
GetSystemDirectoryW
\`\`\`

These findings suggested that the DLL was designed to load or interact with another library while processing an environment variable and some encoded data.

The next step was recovering that environment variable from the process.

### 6. Recovering the DEPOT_SESSION Value

Volatility 3 provides the \`windows.envars\` plugin, which can extract environment variables associated with a process.

Run:

\`\`\`powershell
python vol.py -f $mem windows.envars --pid 8844
\`\`\`

The output revealed:

\`\`\`text
DEPOT_SESSION = CC7F-4E2A-91D3
\`\`\`

This value was important because the suspicious DLL appeared to use it as a key for decoding embedded data.

However, simply searching for the marker \`z=y\vm\` and treating its location as the beginning of the encoded data did not produce the expected result.

The actual data started two bytes before the marker.

To identify the correct offset, I examined the machine-code references to the data.

### 7. Reverse Engineering the DLL to Find the Correct Offset

Instead of repeatedly guessing XOR keys and offsets, I searched the extracted DLL for x86-64 \`LEA\` instruction patterns referencing the relevant memory locations.

Save the following as \`find_blob_offset.py\`:

\`\`\`python
import glob

f = glob.glob('pid.8844.VERSION.dll*.dmp')[0]
d = open(f, 'rb').read()

t = d.find(b'DEPOT_SESSION\x00')
b = d.find(b'z=y\\vm')

print('DEPOT_SESSION @', hex(t))
print('blob @', hex(b))
print('size', len(d))

found = 0

for i in range(0x1000, len(d) - 7):
    if d[i] in (0x48, 0x4c) and d[i + 1] == 0x8d and (d[i + 2] & 0xc7) == 5:
        disp = int.from_bytes(d[i + 3:i + 7], 'little', signed=True)
        tgt = i + 7 + disp

        if abs(tgt - t) < 4 or abs(tgt - b) < 40:
            print('ref at', hex(i), '->', hex(tgt))
            found += 1

print('refs found', found)
\`\`\`

Run:

\`\`\`powershell
python find_blob_offset.py
\`\`\`

The output was:

\`\`\`text
DEPOT_SESSION @ 0x20a0
blob @ 0x20b2
size 28672

ref at 0x11b3 -> 0x20a0
ref at 0x11d4 -> 0x20b0
refs found 2
\`\`\`

The important discovery was:

\`\`\`text
Correct offset: 0x20b0
Marker offset:  0x20b2
\`\`\`

The actual encoded data started two bytes before the marker.

This was the difference between obtaining a valid decoded value and receiving meaningless output.

### 8. Extracting the First Part of the Flag Using XOR

With the correct offset identified, I extracted 23 bytes and XOR-decoded them using the recovered \`DEPOT_SESSION\` value as a repeating key.

\`\`\`python
blob = d[0x20b0:0x20b0 + 23]

sess = b'CC7F-4E2A-91D3'

token = bytes(
    blob[i] ^ sess[i % len(sess)]
    for i in range(23)
)

print('TOKEN', token)
\`\`\`

The result was:

\`\`\`text
TOKEN b'THM{Th3_N1ght_H@s_G0n3_'
\`\`\`

At this stage, I had recovered only the first portion of the flag.

The remaining portion was hidden in the encrypted network communication.

## Network Forensics

### 9. Investigating the Packet Capture

The second forensic artifact was:

\`\`\`text
capture.pcapng
\`\`\`

It contained network communications generated by Clara's laptop.

The objective was to identify the suspicious communication associated with:

\`\`\`text
silent-night.thm
\`\`\`

I opened a PowerShell terminal and navigated to the Wireshark installation directory:

\`\`\`powershell
cd "C:\Program Files\Wireshark"
\`\`\`

Define the packet capture path:

\`\`\`powershell
$p = "C:\Users\Administrator\Desktop\artifacts\capture.pcapng"
\`\`\`

Next, use TShark to summarize TCP conversations:

\`\`\`powershell
.\tshark.exe -r $p -q -z conv,tcp 2>$null
\`\`\`

Among the numerous legitimate Microsoft, Google and Akamai connections, one private-range address stood out:

\`\`\`text
192.168.1.141:443
\`\`\`

I investigated this address further to identify its TLS handshake information and Server Name Indication (SNI).

\`\`\`powershell
.\tshark.exe -r $p -Y "ip.addr==192.168.1.141" -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e tcp.len -e tls.handshake.type -e tls.handshake.extensions_server_name 2>$null
\`\`\`

The relevant output was:

\`\`\`text
14238  ...  10.0.0.15  192.168.1.141  193  1  silent-night.thm
\`\`\`

This confirmed that the suspicious connection was associated with the same hostname discovered inside \`DepotView.exe\`.

### 10. Identifying the TLS Cipher Suite

The next step was examining the negotiated TLS cipher suite.

Run:

\`\`\`powershell
.\tshark.exe -r $p -Y "frame.number==14240" -T fields -e tls.handshake.ciphersuite -e tls.record.version 2>$null
\`\`\`

The output showed:

\`\`\`text
0x009c
\`\`\`

This corresponds to:

\`\`\`text
TLS_RSA_WITH_AES_128_GCM_SHA256
\`\`\`

This discovery was important.

Unlike modern ephemeral key-exchange configurations, this cipher suite uses RSA key transport. The client's pre-master secret is encrypted using the server's RSA public key.

If the corresponding private key can be recovered, the TLS session can potentially be decrypted from the captured handshake.

The absence of a \`ServerKeyExchange\` message was consistent with this RSA key-transport configuration.

### 11. Extracting the Server Certificate

To investigate the RSA public key, I extracted the server certificate from the TLS handshake.

Run:

\`\`\`powershell
$hex = (.\tshark.exe -r $p -Y "frame.number==14240" -T fields -e tls.handshake.certificate 2>$null).Trim()

$hex = ($hex -split ',')[0] -replace ':',''

$bytes = [byte[]]($hex -split '(?<=\G..)(?!$)' | % {
    [Convert]::ToByte($_,16)
})

[IO.File]::WriteAllBytes(
    "C:\Users\Administrator\Desktop\dumps\server.der",
    $bytes
)
\`\`\`

Inspect the certificate:

\`\`\`powershell
certutil -dump C:\Users\Administrator\Desktop\dumps\server.der
\`\`\`

The certificate contained:

\`\`\`text
CN=silent-night.thm
O=Cypher Creek Supply Depot
\`\`\`

It was also using a 1024-bit RSA key.

A 1024-bit RSA key is weak by modern security standards, but its size alone does not make a properly generated key trivially factorable.

The important question was whether its two prime factors had been generated incorrectly.

### 12. Breaking the Weak RSA Key with Fermat Factorization

Fermat's factorization method is effective when an RSA modulus has two prime factors that are unusually close to one another.

For an RSA modulus:

\[
n=pq
\]

Fermat's method searches for integers satisfying:

\[
a^2-b^2=n
\]

Which can be rewritten as:

\[
p=a-b
\]

\[
q=a+b
\]

I used Python and the \`cryptography\` library to extract the RSA modulus from the certificate and perform the factorization.

Install the dependency if required:

\`\`\`bash
python -m pip install cryptography
\`\`\`

The factorization code:

\`\`\`python
from cryptography import x509
from math import isqrt

cert = x509.load_der_x509_certificate(
    open('server.der', 'rb').read()
)

n = cert.public_key().public_numbers().n

a = isqrt(n) + 1

for i in range(5_000_000):
    b2 = a * a - n
    b = isqrt(b2)

    if b * b == b2:
        p = a - b
        q = a + b

        print('FERMAT p =', p)
        print('FERMAT q =', q)
        break

    a += 1
\`\`\`

The factorization completed successfully, revealing two unusually close prime factors.

This confirmed that the RSA modulus had been deliberately generated with weak prime selection.

Using the recovered primes, the RSA private exponent can be calculated:

\[
\phi(n)=(p-1)(q-1)
\]

\[
d=e^{-1}\bmod \phi(n)
\]

Where the public exponent was:

\`\`\`python
e = 65537
d = pow(e, -1, (p - 1) * (q - 1))
\`\`\`

The private key was then reconstructed from the RSA parameters using the \`cryptography\` library's \`RSAPrivateNumbers\` and \`RSAPublicNumbers\` classes.

**Takeaway:** RSA security depends on the difficulty of factoring the modulus. Poorly generated RSA primes can expose private keys even when a standard algorithm is used.

### 13. Manually Decrypting TLS 1.2

Although the RSA private key had been recovered, the remaining network traffic was not immediately readable.

Wireshark's built-in RSA key decryption workflow did not successfully decrypt the captured packets in this environment.

Therefore, the TLS session had to be reconstructed programmatically.

The process involved:

1. Parsing the TLS handshake messages.
2. Extracting the encrypted pre-master secret.
3. Decrypting it using the recovered RSA private key.
4. Deriving the TLS session keys.
5. Decrypting the AES-GCM application data records.

The first attempt used the traditional TLS 1.2 master-secret derivation:

\`\`\`text
client_random + server_random
\`\`\`

However, the decryption failed with:

\`\`\`text
InvalidTag
\`\`\`

The reason was the Extended Master Secret (EMS) extension.

EMS, specified in RFC 7627, changes the master-secret derivation by using a hash of the handshake transcript.

Instead of relying only on the client and server random values, the derivation uses the session hash.

The two derivation methods were tested:

\`\`\`python
for name, ms in (
    ("EMS", prf(pms, b"extended master secret", session_hash, 48)),
    ("normal", prf(pms, b"master secret", cr + sr, 48))
):
    # Attempt to derive and validate the TLS session keys.
    ...
\`\`\`

The successful result was:

\`\`\`text
msg types [1, 2, 11, 14, 16]

===== EMS worked =====
\`\`\`

The decrypted request was:

\`\`\`http
GET /manifest/latest HTTP/1.1
Host: silent-night.thm
\`\`\`

The corresponding server response contained a JSON manifest:

\`\`\`json
{
    "depot": "Cypher Creek Supply Depot",
    "manifest": "2.3",
    "cipher": "rc4",
    "key": "depot token",
    "encoding": "hex",
    "sealed": "dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"
}
\`\`\`

This response revealed the final missing information:

- Encryption algorithm: RC4
- Encoding: Hexadecimal
- Key: Depot token
- Encrypted data: The \`sealed\` value

The token recovered from the malicious DLL was therefore the key needed to decrypt the remaining flag.

## Final Flag Recovery

### 14. Decrypting the Final Payload Using RC4

The final step was combining both forensic discoveries.

From memory:

\`\`\`python
token = b'THM{Th3_N1ght_H@s_G0n3_'
\`\`\`

From the decrypted network response:

\`\`\`text
dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190
\`\`\`

I implemented RC4 in Python.

Save the following as \`decrypt_flag.py\`:

\`\`\`python
def rc4(key, data):
    S = list(range(256))
    j = 0

    # Key Scheduling Algorithm
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # Pseudo-Random Generation Algorithm
    i = j = 0
    out = bytearray()

    for c in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256

        S[i], S[j] = S[j], S[i]

        out.append(c ^ S[(S[i] + S[j]) % 256])

    return bytes(out)


token = b'THM{Th3_N1ght_H@s_G0n3_'

sealed = bytes.fromhex(
    'dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190'
)

flag = rc4(token, sealed)

print("Recovered flag:", token + flag)
\`\`\`

Run:

\`\`\`bash
python decrypt_flag.py
\`\`\`

The decrypted payload completed the flag.

## Flag

| # | Flag |
|---|---|
| 1 | \`THM{Th3_N1ght_H@s_G0n3_S1l3nt_Th1s_T1Me_Ar0unD}\` |

## Key Lessons

- **Memory Forensics:** Volatility 3 can reveal suspicious processes, loaded modules, environment variables and network artifacts from a Windows memory image.
- **DLL Sideloading:** Applications can load malicious DLLs placed alongside legitimate executables through Windows DLL search-order behavior.
- **Windows Process Analysis:** Process trees and command-line arguments provide valuable information about how suspicious applications were launched.
- **Binary Analysis:** Examining both ASCII and UTF-16 strings can reveal hidden information inside Windows executables.
- **Reverse Engineering:** Understanding machine instructions and memory references can be more reliable than guessing data offsets.
- **XOR Encryption:** Repeating-key XOR can conceal embedded data, especially when the key is recovered from another source.
- **Network Forensics:** Packet captures can reveal suspicious infrastructure, TLS handshakes, server names and communication patterns.
- **RSA Cryptanalysis:** Poorly generated RSA primes can expose private keys through Fermat factorization.
- **TLS 1.2:** Understanding cipher suites and key-exchange mechanisms is essential when investigating encrypted network traffic.
- **Extended Master Secret:** TLS key derivation must account for negotiated extensions such as EMS.
- **RC4:** The final payload demonstrated how a recovered encryption key can unlock data obtained from a separate forensic artifact.
- **Evidence Correlation:** Neither the memory image nor the packet capture independently contained the complete flag.

## Completion

SQ5: Silent Night required correlating two independent forensic artifacts to reconstruct the complete incident.

The memory investigation exposed the suspicious \`DepotView.exe\` process, its sideloaded \`version.dll\`, and the \`DEPOT_SESSION\` value.

The network investigation identified the suspicious TLS connection, exposed the weak RSA implementation and allowed the encrypted server response to be recovered.

Finally, the token extracted from memory was used to decrypt the RC4 payload and recover the complete flag.

Successfully recovered **1/1 flags**, earning 120 XP and collecting the Hiking Boots.

**SQ5: Silent Night — Completed.**

---

*Write-up by LordKraken*
