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

*Write-up by Lord Kraken*
