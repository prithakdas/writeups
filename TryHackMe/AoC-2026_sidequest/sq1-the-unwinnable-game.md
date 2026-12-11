# SQ1: The Unwinnable Game

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026 sidequest  
**Difficulty:** Easy  
**Room:** [SQ1: The Unwinnable Game](https://tryhackme.com/room/sq1theunwinnablegame)  

> This write-up documents the solve path and the five flags recovered during the room. It is intended as a learning record; run the techniques only in the authorized TryHackMe environment.

## Overview

The room presents a game whose scoring and progression logic should not be trusted as a security boundary. The solve involved tracing the application's client/server workflow, identifying where trust was misplaced, and following the exposed data and privileged functionality to complete the challenge.

## Flags

| # | Flag |
|---|---|
| 1 | `THM{never_trust_a_client_side_scoreboard}` |
| 2 | `THM{the_stream_gives_up_its_files}` |
| 3 | `THM{the_key_was_hiding_in_the_comments}` |
| 4 | `THM{same_recipe_every_time}` |
| 5 | `THM{the_yeti_trusted_too_soon}` |

## Attack Path

### 1. Client-side score trust

The game’s score/progression mechanism relied on values that could be influenced from the client side. By inspecting the client-side logic and the request flow, we identified that the server did not independently enforce the intended game result.

The important lesson is that client-side scores, state, and completion indicators are untrusted input. A server should calculate or independently validate them.

### 2. Recovering files from the exposed stream

The next stage involved examining the application's streaming/data behavior. The stream disclosed files that were useful for progressing through the challenge.

**Takeaway:** Treat streams and debug/data endpoints as potentially sensitive interfaces. Apply authorization to every resource exposed through them.

### 3. Finding the hidden key

We inspected the available application material and found a key disclosed in comments. This provided the information needed for the next stage.

**Takeaway:** Comments, source maps, build artifacts, and other developer-facing remnants should not contain secrets.

### 4. Reusing the recovery path

The recovery functionality accepted input that was not handled safely. The solve demonstrated how an unsafe input path could be abused to execute unintended behavior and retrieve the next challenge information.

**Takeaway:** Avoid passing user-controlled data into shell commands. Use safe APIs, strict input validation, and least-privilege execution.

### 5. Privileged runner and final flag

The final stage followed the privileged maintenance/runner workflow. The challenge's trust assumptions around the operator/maintenance process allowed the final flag to be recovered.

**Takeaway:** Maintenance jobs and privileged automation need strict ownership and permission checks. Never let lower-privileged users influence privileged task execution.

## Python Helpers for Beginners

The room notes above summarize the stages, but the exact request URLs, parameter names, stream format, and runner interface were not preserved in this write-up. The snippets below are therefore **reusable learning helpers**, not claimed to be the exact exploit scripts used to obtain the flags. Replace the placeholders only with values observed in your own authorized room session.

### 1. Inspect an HTTP endpoint

Use this to inspect a response's status, headers, and a short preview of its body while investigating an endpoint.

Install the dependency:

```bash
python3 -m pip install requests
```

Save as `inspect_endpoint.py`:

```python
import requests

url = "https://TARGET-HOST/REPLACE-WITH-ENDPOINT"

try:
    response = requests.get(url, timeout=10)
    print(f"[+] Status: {response.status_code}")
    print("[+] Response headers:")
    for name, value in response.headers.items():
        print(f"    {name}: {value}")

    print("\\n[+] Body preview:")
    print(response.text[:1000])
except requests.RequestException as error:
    print(f"[-] Request failed: {error}")
```

Run it:

```bash
python3 inspect_endpoint.py
```

### 2. List resources referenced by a text stream or playlist

Some streaming formats contain lines that reference other resources. This basic helper prints HTTP(S) resource references found in a text response. It does not assume a particular stream format or automatically download files.

Save as `list_stream_resources.py`:

```python
import requests
from urllib.parse import urljoin, urlparse

stream_url = "https://TARGET-HOST/REPLACE-WITH-STREAM"

response = requests.get(stream_url, timeout=10)
response.raise_for_status()

print(f"[+] Stream status: {response.status_code}")
print("[+] Referenced resources:")

for line in response.text.splitlines():
    item = line.strip()

    if not item or item.startswith("#"):
        continue

    resource_url = urljoin(stream_url, item)
    if urlparse(resource_url).scheme in ("http", "https"):
        print(resource_url)
```

Run it:

```bash
python3 list_stream_resources.py
```

Review the output and request only resources that are in scope for the room.

### 3. Search a downloaded JavaScript file for comments

If you have downloaded a JavaScript file during source inspection, this helper prints comment text for manual review. It uses simple regular expressions, so it is a starting point rather than a full JavaScript parser.

Save as `find_js_comments.py`:

```python
import re
from pathlib import Path

source = Path("app.js").read_text(encoding="utf-8", errors="replace")

# Remove quoted strings first to reduce some false matches.
without_strings = re.sub(
    r'''(["'`])(?:\\\\.|(?!\\1).)*?\\1''',
    '""',
    source,
    flags=re.DOTALL,
)

patterns = [
    r"//[^\\n]*",
    r"/\\*[\\s\\S]*?\\*/",
]

for pattern in patterns:
    for match in re.finditer(pattern, without_strings):
        print(match.group(0))
        print("-" * 40)
```

Run it:

```bash
python3 find_js_comments.py
```

Manually review any comments you find. Do not assume every comment contains a secret, and do not use discovered credentials outside the authorized challenge.

### 4. Understand why client-side values are untrusted

When testing a score or progress value, first inspect the browser's Network panel to understand the request and identify which values are sent by the client. The following is a **safe local demonstration** of why a server must validate submitted values; it does not target the TryHackMe room.

```python
# Example of server-side validation logic.
# Never accept a client-submitted score as proof of completion.

def calculate_score(correct_answers: int, total_questions: int) -> int:
    if total_questions <= 0:
        raise ValueError("total_questions must be positive")

    if not 0 <= correct_answers <= total_questions:
        raise ValueError("Invalid answer count")

    return round((correct_answers / total_questions) * 100)


score = calculate_score(correct_answers=7, total_questions=10)
print(f"Validated score: {score}%")
```

The key principle: the server should derive or independently verify important values instead of trusting a score or completion flag supplied by the browser.

## Key Lessons

- Never trust client-side state for authorization, scoring, or completion.
- Protect streaming endpoints and enforce object-level access control.
- Do not embed secrets in comments or publicly served application artifacts.
- Avoid shell command construction with untrusted input.
- Audit privileged runners, maintenance jobs, and operator workflows.
- Keep secrets and credentials out of source code and challenge-facing artifacts.

## Completion

All five flags were recovered, completing **SQ1: The Unwinnable Game**, the Sidequests 2026 room associated with Advent of Cyber 2026.

---

*Write-up by LordKraken*
