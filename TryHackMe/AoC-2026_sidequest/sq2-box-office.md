# SQ2: Box Office

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026 sidequest  
**Difficulty:** Medium  
**Category:** File Forensics  
**Room:** [SQ2: Box Office](https://tryhackme.com/room/sq2-box-office-4npjbgdt)

> This write-up documents the forensic approach used to inspect the Yeti's video message, identify an embedded executable, and recover the room code. Run the techniques only against files provided by the authorized TryHackMe room.

## Overview

The challenge provides a video message from the Bandit Yeti. There is no target machine to exploit: the supplied MP4 itself is the evidence.

The important clue is to **look deep within**. Rather than treating the file as only a playable video, inspect its media streams, container structure, and binary contents. The investigation revealed an ELF executable embedded in the MP4. That executable contains a Sokoban-style crate-pushing game; completing the puzzle reveals the code.

## Challenge Details

| Property | Value |
|---|---|
| Challenge | SQ2: Box Office |
| Category | File Forensics |
| Difficulty | Medium |
| Evidence | Downloaded MP4 video |
| Video duration | 46.12 seconds |
| Resolution | 1920 × 1080 |
| Video codec | H.264 |
| Audio codec | AAC |

## Attack Path

### 1. Download and identify the evidence

Download the video using **Download Task Files** in the room. Keep the original file unchanged and work on a copy.

Start by identifying the file type and its media streams:

```bash
file challenge.mp4
ffprobe -v error -show_format -show_streams challenge.mp4
```

The supplied evidence is an MP4 container with an H.264 video stream and an AAC audio stream. The video is approximately 46 seconds long at 1920 × 1080.

**Takeaway:** A familiar extension does not guarantee that a file contains only the data normally associated with that format. Establish the file's actual structure before deciding where to look.

### 2. Inspect the MP4 container

An MP4 file is made up of boxes (also called atoms). These boxes describe media data and metadata. A quick visual inspection of the video may show nothing unusual, so examine the underlying bytes and the container layout.

```bash
xxd -g 1 challenge.mp4 | less
```

You can also search for common binary signatures:

```bash
grep -aob $'\\x7fELF' challenge.mp4
```

The ELF magic value is:

```text
7f 45 4c 46
```

This signature identifies the beginning of an ELF executable. In this challenge, an ELF header was found within the MP4 data, indicating that the video file held more than its expected media content.

**Takeaway:** File signatures and offsets can reveal data that file extensions and media players do not show. Search for embedded content, but validate any hit by examining its surrounding structure.

### 3. Understand the embedded executable

The embedded content begins with the ELF magic bytes `7f 45 4c 46`. A standard 64-bit ELF header is 64 bytes. The signature is a strong lead, but a proper extraction should use the offset and file boundaries established during analysis rather than assuming every occurrence is a complete executable.

After extracting the embedded executable, identify it before running it:

```bash
file extracted.elf
readelf -h extracted.elf
strings -a extracted.elf | less
```

These commands help establish the binary format, architecture, and any useful printable strings.

**Safety note:** Treat unknown binaries as untrusted. Prefer static inspection first. Execute only in an isolated environment, such as a disposable VM, with no sensitive files or credentials available.

### 4. Run and solve the Sokoban puzzle

The embedded executable launches a Sokoban-style crate-pushing puzzle. The objective is to move the crates onto the target squares without blocking the route.

Sokoban requires planning: a crate pushed into a corner or against an unusable wall may make the puzzle unsolvable. Think through the sequence before committing to moves, and avoid pushing a crate unless its destination and the player's route remain viable.

Completing the puzzle reveals the code required by the room.

**Takeaway:** Forensic analysis can uncover an entirely different program concealed inside an ordinary media file. The final step may require understanding and interacting with the recovered content, not merely extracting it.

## Final Code

The recovered code uses the format requested by the room (`ABC-DEFGH`):

```text
BCA-BGHCD
```

Submit the code in the SQ2: Box Office room. It is not wrapped in the usual `THM{...}` format.

## Useful Forensic Commands

The following commands are useful when investigating a media file that may contain hidden data:

| Command | Purpose |
|---|---|
| `file challenge.mp4` | Identify the file type |
| `ffprobe -v error -show_format -show_streams challenge.mp4` | Inspect media streams and container metadata |
| `xxd -g 1 challenge.mp4` | Inspect the raw bytes |
| `grep -aob $'\\x7fELF' challenge.mp4` | Locate ELF magic bytes |
| `readelf -h extracted.elf` | Inspect the ELF header |
| `strings -a extracted.elf` | Search for printable strings |

These are investigation helpers; the exact extraction offset and length should be taken from the file analysis rather than guessed.

## Key Lessons

- Do not assume a media file contains only audio and video streams.
- Understand container formats such as MP4 and inspect their underlying box structure.
- Use magic bytes and file signatures to identify embedded content.
- Validate embedded-file boundaries before carving data out of a larger file.
- Inspect unknown executables statically before considering execution.
- Use an isolated environment when interacting with recovered binaries.
- Treat puzzle-solving as part of the analysis when the recovered artifact is itself an interactive program.

## Completion

The Yeti's message concealed an ELF executable inside the MP4. Recovering and solving the embedded Sokoban game revealed the code, completing **SQ2: Box Office**, the File Forensics sidequest.

---

*Write-up by LordKraken*