# SQ6: The Matryoshka

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026  
**Difficulty:** Hard  
**Category:** Boot2Root / Infrastructure Security  
**Points:** 90 XP  
**Collectible:** Carabiner  
**Room:** SQ6: The Matryoshka

> This write-up documents the investigation of the layered infrastructure in SQ6: The Matryoshka. The challenge moves from a public-facing Operator Portal through internal services, a telemetry-processing pipeline, an SSH gateway, a deployment runner, Docker environments and Redis. All testing was performed within the authorized TryHackMe lab environment.

## Overview

SQ6: The Matryoshka is the sixth Sidequest of Advent of Cyber 2026. The challenge focuses on understanding how multiple systems and computing environments interact, with each layer concealing another part of the infrastructure.

The investigation begins with an Operator Portal exposed on a non-standard port. From there, the challenge leads into internal services responsible for receiving telemetry, processing files and building manifests.

Further investigation reveals a restricted SSH gateway and a deployment system operating inside a container. The later stages explore host filesystem mounts, container privileges and access to the Docker socket. A separate Redis service provides another path to a flag.

## Challenge Details

| Property | Value |
|---|---|
| Challenge | SQ6: The Matryoshka |
| Platform | TryHackMe |
| Category | Boot2Root / Infrastructure Security |
| Difficulty | Hard |
| Points | 90 XP |
| Estimated duration | 60 minutes |
| Total flags | 6 |
| Collectible | Carabiner |

## Attack Path

### 1. Reconnaissance — Finding Open Ports

After starting the room, I received a target IP address. The address in the walkthrough was:

```text
10.80.163.172
```

Your target IP may be different. Always use the IP displayed in your own TryHackMe room.

Create a working directory and set the target IP:

```bash
mkdir -p ~/SQ6-Matryoshka
cd ~/SQ6-Matryoshka

export TARGET="YOUR_TARGET_IP"
```

I used Nmap to scan all TCP ports:

```bash
nmap -Pn -p- -T4 -oN full-scan.txt "$TARGET"
```

The scan identified **278 open TCP ports**.

One particularly interesting service was running on port **5723**:

```text
http://TARGET_IP:5723
```

This was the Operator Portal and became the starting point for the investigation.

### 2. Flag 1 — Through the First Wall

The Operator Portal had a status page that accepted a `node` parameter:

```text
http://TARGET_IP:5723/status?node=test
```

To check whether the input was interpreted as template syntax, I tested a simple mathematical expression:

```bash
curl -G \
  --data-urlencode 'node={{7*7}}' \
  "http://$TARGET:5723/status"
```

The application evaluated the expression and returned:

```text
49
```

This indicated **Server-Side Template Injection (SSTI)**. The application used a Python web framework with the Jinja2 template engine.

After gaining access to the Portal container, I inspected the application files and configuration. One important file was:

```text
/etc/relay/pipeline.conf
```

It described internal services, including the FTP dropbox, Collector and Builder. This showed that the Portal was connected to a larger environment.

The first flag was located in the Portal container.

### 3. Flag 2 — Feed the Stream and See What It Builds

The next stage involved the FTP service, which received telemetry log files.

A sample telemetry record followed this format:

```text
2024-03-11T09:14:02|creekside_inn|heartbeat ok
2024-03-11T09:14:08|millpond_house|batch accepted
```

Each line contained three fields:

```text
timestamp|source|message
```

The processing pipeline worked as follows:

```text
Upload a .log file
        |
        v
    FTP Dropbox
        |
        v
      Collector
        |
        v
  Normalized records
        |
        v
      Builder
```

The Collector generated a receipt after processing certain uploaded files.

I noticed that different values in the source field produced different results. For example:

```text
sq6_newbranch/child
```

was processed successfully, while:

```text
manifests/child
```

did not produce the expected receipt.

This suggested that the source field could influence filesystem paths.

The Builder monitored the following directory:

```text
/ingest/normalized/manifests
```

The relevant manifest files used the YAML `.yml` extension. The Builder's unsafe YAML parsing could interpret Python-specific instructions rather than treating the content only as data.

Following the uploaded file from the FTP dropbox through the Collector and into the Builder led to the second flag. The flag was located in the Builder environment, not the original Portal.

### 4. Flag 3 — A Shell That Isn't a Shell

The next stage involved an SSH gateway running on a non-standard port.

The connection format was:

```bash
ssh -p 4117 relay@"$TARGET"
```

After connecting, the environment used a restricted Bash shell called `rbash`.

I examined the allowed commands and paid particular attention to:

```text
vi
```

Some text editors support external command execution, which can create a way around restricted shell environments.

The gateway also contained a special executable:

```text
/usr/local/bin/relay-token
```

I inspected its permissions:

```bash
ls -la /usr/local/bin/relay-token
```

The executable's SUID permissions were important because an SUID program can run with the effective user ID of its owner.

Investigating the allowed commands and the helper program led to the third flag.

### 5. Flag 4 — Out of the Box

From the SSH gateway, I discovered an internal deployment runner at:

```text
172.20.0.2:8000
```

The deployment interface exposed:

```text
POST /deploy
```

The runner operated inside a container but had access to a mounted filesystem at:

```text
/host
```

A Docker mount can make host filesystem paths available inside a container. If sensitive host directories are mounted unnecessarily, a compromised application inside the container may gain access to resources outside its intended environment.

Investigating the deployment runner and its host-mounted filesystem led to the fourth flag.

### 6. Flag 5 — Past the Last Wall

This stage focused on the difference between root privileges inside a container and root privileges on the host.

I checked the current user with:

```bash
id
```

A process running as UID 0 inside a container does not automatically have unrestricted access to the host. Container isolation, Linux capabilities, filesystem mounts and security profiles all affect what it can access.

The environment also used AppArmor, a Linux security module that restricts what applications can access or execute.

Another important discovery was the Docker socket:

```text
/host/run/docker.sock
```

The Docker socket allows programs to communicate with the Docker daemon, which manages containers. Access to the socket is sensitive because it can provide substantial control over the container runtime.

Investigating the container permissions, mounted host resources and Docker socket led to the fifth flag.

### 7. Flag 6 — The One Service Standing All Alone

The final flag followed a separate path through Redis.

The Redis service was discovered at:

```text
172.18.0.9:6379
```

After connecting through the authorized lab foothold, I used Redis commands to inspect the database.

Check the number of keys:

```bash
redis-cli DBSIZE
```

List keys:

```bash
redis-cli --scan
```

Retrieve a string value:

```bash
redis-cli GET key_name
```

Two relevant keys were:

```text
cypher:note
cypher:side_flag
```

The note provided information about the unusual port arrangement, while the other key contained the challenge's side-flag data.

This completed the sixth flag.

## Flag

| # | Flag |
|---|---|
| 1 | `THM{the_portal_was_only_the_first_wall}` |
| 2 | `THM{the_stream_compiles_what_you_feed_it}` |
| 3 | `THM{a_shell_that_isnt_a_shell}` |
| 4 | `THM{the_socket_was_the_skeleton_key}` |
| 5 | `THM{root_in_a_box_is_not_root_on_the_mountain}` |
| 6 | `THM{nothing_in_this_town_is_where_it_should_be}` |

## Key Lessons

- **Server-Side Template Injection:** User input should not be interpreted as server-side template code.
- **File Processing:** Validate filenames and paths, and use safe YAML loaders when processing untrusted files.
- **Linux Permissions:** Restricted shells and SUID executables must be configured carefully.
- **Container Security:** Root inside a container does not automatically mean root on the host.
- **Docker Socket:** Access to the Docker daemon socket can expose powerful container-management capabilities.
- **Redis Security:** Internal databases should have appropriate authentication and network restrictions.
- **Enumeration:** Following the relationships between services can reveal paths that are not visible from the initial entry point.

## Completion

SQ6: The Matryoshka involved investigating a public-facing portal, internal services, a telemetry-processing pipeline, an SSH gateway, a deployment runner, Docker security boundaries and Redis.

The challenge demonstrated how weaknesses across connected components can combine to expose systems beyond the original entry point.

Successfully recovered **6/6 flags**, earning 90 points and collecting the Carabiner.

**SQ6: The Matryoshka — Completed.**

---

*Write-up by LordKraken*
