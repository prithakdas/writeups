# SQ6: The Matryoshka

**Platform:** TryHackMe  
**Event:** Sidequests 2026 — Advent of Cyber 2026  
**Difficulty:** Hard  
**Category:** Boot2Root / Web Exploitation / Linux Privilege Escalation / Container Security  
**Points:** 90 XP  
**Collectible:** Carabiner  
**Room:** [SQ6: The Matryoshka](https://tryhackme.com/)

> This write-up documents the investigation of a layered infrastructure environment in the Cypher Creek series. The challenge begins with a public-facing Operator Portal and progresses through internal services, a telemetry-processing pipeline, a restricted SSH gateway, a deployment runner, Docker security boundaries and a separate Redis service. All testing was performed within the authorized TryHackMe lab environment.

## Overview

SQ6: The Matryoshka is the sixth Sidequest of Advent of Cyber 2026. The challenge focuses on understanding how multiple systems and computing environments interact, with each layer concealing another part of the infrastructure.

The investigation begins with an Operator Portal exposed on a non-standard port. From there, the challenge leads into a network of internal services responsible for receiving telemetry, processing files and building manifests.

Further investigation reveals a restricted SSH gateway and a deployment system operating inside a container. The final stages explore the security implications of host filesystem mounts, container privileges and access to the Docker socket. A separate Redis service provides an additional path to one of the flags.

The challenge demonstrates how weaknesses across connected components can combine to expose systems beyond the original entry point.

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
| Main themes | SSTI, file processing, Linux permissions, Docker and Redis |

## Attack Path

## 1. Understanding the environment

The room presents what initially appears to be a telemetry node. Behind the public-facing portal is a group of services that exchange files and perform different tasks.

The high-level investigation path can be represented as:

~~~text
Kali Linux
   |
   v
Public Operator Portal
   |
   v
Internal services
   |
   +---- FTP Dropbox
   |        |
   |        v
   |     Collector
   |        |
   |        v
   |      Builder
   |
   +---- SSH gateway
   |        |
   |        v
   |   Deployment runner
   |        |
   |        v
   |   Docker / mounted host files
   |
   +---- Redis service
~~~

The important lesson is that the services are not independent. Information accepted by one component may be processed by another, and a foothold in one environment can reveal access to a different network or service.

### Tools used

- **Nmap** — port and service enumeration.
- **curl** — interacting with HTTP endpoints.
- **Python** — scripting and data handling.
- **FTP** — examining the telemetry dropbox.
- **SSH** — accessing the restricted gateway.
- **Redis CLI** — inspecting the key-value store.
- **Linux utilities** — checking files, permissions, processes, and mounts.
- **Docker concepts and tooling** — understanding container boundaries and runtime access.

## 2. Starting the machine and reconnaissance

After starting the room, I received a target IP address. The address in the source walkthrough was 10.80.163.172; your assigned IP may be different.

I created a working directory and set the target variable:

~~~bash
mkdir -p ~/SQ6-Matryoshka
cd ~/SQ6-Matryoshka

export TARGET="YOUR_TARGET_IP"
~~~

I then performed a full TCP port scan:

~~~bash
nmap -Pn -p- -T4 -oN full-scan.txt "$TARGET"
~~~

The scan identified **278 open TCP ports**. This made initial enumeration noisy, so it was important not to assume that a standard port number necessarily represented the most useful service.

One notable service was the Operator Portal on port **5723**:

~~~text
http://TARGET_IP:5723
~~~

The portal provided the first entry point into the challenge.

**Takeaway:** An open port is only an indication that something is listening. Identify the actual service and understand its responses before deciding whether it is relevant.

## 3. Flag 1 — Through the First Wall

### Server-Side Template Injection (SSTI)

The Operator Portal exposed a status page that accepted a node parameter:

~~~text
/status?node=test
~~~

To check whether the application interpreted user input as template syntax, I tested a harmless arithmetic expression:

~~~bash
curl -G \
  --data-urlencode 'node={{7*7}}' \
  "http://$TARGET:5723/status"
~~~

The application evaluated the expression and returned 49. This was an indication of **Server-Side Template Injection (SSTI)**.

SSTI occurs when an application treats user-controlled input as part of a server-side template rather than as ordinary data. In this case, the application used a Python web framework with the Jinja2 template engine.

A vulnerable pattern can look like this:

~~~python
node = request.args.get("node", "")
template = "Node status: " + node
return render_template_string(template)
~~~

The unsafe operation is concatenating user-controlled input into a template and then rendering that template. The safer approach is to keep the template fixed and pass user input as data.

After obtaining access to the Portal container in the authorized lab, I inspected the application files and configuration. One useful file was:

~~~text
/etc/relay/pipeline.conf
~~~

It described internal components such as the FTP dropbox, Collector, and Builder. This configuration showed that the portal was only the first layer of a larger environment.

**Flag location:** The first flag was in the Portal container's application environment.

**Result:** Flag 1 captured.

## 4. Mapping the internal services

The Portal was connected to several Docker containers and internal services. The important components were:

| Component | Role |
|---|---|
| Portal | Public-facing website |
| Dropbox | Receives telemetry files over FTP |
| Collector | Reads and normalizes incoming records |
| Builder | Processes normalized data and creates manifests |
| Gate | Provides restricted SSH access |
| Cache | Stores data in Redis |

This discovery changed the direction of the investigation. Instead of treating the portal as the whole target, I followed the data and configuration references to understand how the internal components interacted.

## 5. Flag 2 — Feed the Stream and See What It Builds

### Following the telemetry pipeline

The FTP service accepted telemetry log files. A sample record followed this general format:

~~~text
2024-03-11T09:14:02|creekside_inn|heartbeat ok
2024-03-11T09:14:08|millpond_house|batch accepted
~~~

Each line contained three fields:

~~~text
timestamp|source|message
~~~

The processing flow was:

~~~text
Upload .log file
      |
      v
FTP Dropbox
      |
      v
Collector reads the file
      |
      v
Records are normalized
      |
      v
Builder processes relevant files
~~~

The Collector generated a receipt after processing certain uploads. A receipt included information such as the number of lines read and records normalized. This helped confirm whether the input had been accepted and processed.

### Investigating source names and paths

I compared the behaviour of different source-field values. For example, a nested value such as:

~~~text
sq6_newbranch/child
~~~

was processed, while another value:

~~~text
manifests/child
~~~

did not produce the expected receipt.

These differences suggested that the source field influenced filesystem paths and that some names conflicted with existing files or directories. This is an important input-validation issue: an application should not let untrusted data determine arbitrary filesystem destinations.

### The Builder and YAML processing

The Builder monitored a manifest directory:

~~~text
/ingest/normalized/manifests
~~~

The relevant manifests used the YAML .yml extension. YAML is commonly used for configuration because it is human-readable, but the way a YAML document is parsed matters.

An unsafe YAML loader can interpret Python-specific object instructions instead of treating the document strictly as data. If an attacker can control a file that a privileged or sensitive worker later parses, the file-processing pipeline may become an execution path.

The key investigation questions were:

1. What format does the Collector expect?
2. Where are normalized records written?
3. Can the source field influence the destination path?
4. Which manifest files does the Builder process?
5. How does the Builder handle unexpected YAML content?

The second flag belonged to the **Builder environment**, not the original Portal. Following the uploaded data through the Collector and into the Builder was the important part of this stage.

**Result:** Flag 2 captured.

## 6. Flag 3 — A Shell That Isn't a Shell

### Accessing the SSH gateway

The next stage involved an SSH gateway listening on a non-standard port. The connection format was:

~~~bash
ssh -p 4117 relay@"$TARGET"
~~~

The account credentials were associated with deployment configuration discovered during the Builder investigation.

After connecting, the environment presented a restricted Bash shell (rbash). A restricted shell limits commands and operations that a user can perform, but it is only one part of a security boundary.

### Investigating allowed commands

I examined the available commands and paid particular attention to vi, a terminal text editor. Some editors provide features that can invoke external commands, so allowing an editor in a restricted environment can undermine the intended restrictions if it is not configured safely.

The gateway also contained a helper executable:

~~~text
/usr/local/bin/relay-token
~~~

I inspected its permissions:

~~~bash
ls -la /usr/local/bin/relay-token
~~~

The SUID bit is important because an executable with SUID permissions can run with the effective user ID of the file owner. A privileged helper must therefore be reviewed carefully: its behaviour may expose capabilities beyond those of the account invoking it.

The investigation of the restricted command environment and the helper program led to the third flag.

**Result:** Flag 3 captured.

## 7. Flag 4 — Out of the Box

### Investigating the deployment runner

From the SSH gateway, I discovered another internal network and a deployment runner at:

~~~text
172.20.0.2:8000
~~~

The runner exposed a deployment endpoint:

~~~text
POST /deploy
~~~

Deployment runners are designed to automate operational tasks such as updating applications, restarting services, or executing maintenance operations. Because they can perform powerful actions, their interfaces should be authenticated and tightly restricted.

### Container mounts and host filesystems

The deployment runner operated inside a container but had access to a filesystem mounted at:

~~~text
/host
~~~

A Docker mount makes a host or other filesystem path available inside a container. This is useful for legitimate operational tasks, but mounting sensitive host directories into an application container can weaken isolation.

The key question was not simply whether the runner was inside a container. It was what resources had been made available to it through mounts and what actions its deployment interface could perform.

The fourth flag was associated with investigating the runner's execution environment and the host-mounted filesystem.

**Result:** Flag 4 captured.

## 8. Flag 5 — Past the Last Wall

### Container root is not automatically host root

One of the central lessons in this stage was the difference between having root privileges inside a container and controlling the underlying host.

On Linux, the root account normally has UID 0. The current identity can be checked with:

~~~bash
id
~~~

However, a process reporting UID 0 inside a container does not automatically have unrestricted access to the host. Container isolation, Linux capabilities, filesystem mounts, and security profiles all affect what the process can do.

### AppArmor and runtime restrictions

AppArmor is a Linux security module that applies security profiles to restrict what programs can access or execute. In this environment, restrictions protected certain files even when the process had elevated privileges inside the container.

### The Docker socket

A particularly important resource was:

~~~text
/host/run/docker.sock
~~~

The Docker socket is a communication endpoint used to access the Docker daemon. The daemon manages containers and their configurations. Access to this socket is highly sensitive because it can provide substantial control over the container runtime.

This is why exposing the Docker socket to an application container can undermine the isolation that containers are intended to provide. The security impact depends on the daemon's configuration and the permissions available to the process accessing the socket.

The final part of this stage involved understanding the relationship between:

- The deployment container's privileges.
- The mounted host filesystem.
- AppArmor and other container restrictions.
- The Docker socket and runtime management.
- The protected vault.

The fifth flag reinforced that container security is not determined by the process identity alone.

**Result:** Flag 5 captured.

## 9. Flag 6 — The One Service Standing All Alone

The final flag followed a separate path through Redis rather than continuing the main container chain.

### Redis enumeration

Redis is an in-memory key-value data store. It stores values under named keys, making it useful for caching and other application data.

The Redis service discovered in the lab was at:

~~~text
172.18.0.9:6379
~~~

Once connected through the authorized lab foothold, I used Redis commands to inspect the database.

Check the number of keys:

~~~bash
redis-cli DBSIZE
~~~

List keys using the scan interface:

~~~bash
redis-cli --scan
~~~

Retrieve a string value:

~~~bash
redis-cli GET key_name
~~~

Two relevant keys were:

~~~text
cypher:note
cypher:side_flag
~~~

The note provided context about the unusual port arrangement, while the other key contained the challenge's side-flag data.

This stage was a useful reminder that not every finding has to be part of one continuous attack chain. A separate service with weak access controls can expose important information independently.

**Result:** Flag 6 captured.

## 10. Completion summary

| Flag | Objective | Status |
|---:|---|---|
| 1 | Through the First Wall | Captured |
| 2 | Feed the Stream and See What It Builds | Captured |
| 3 | A Shell That Isn't a Shell | Captured |
| 4 | Out of the Box | Captured |
| 5 | Past the Last Wall | Captured |
| 6 | The One Service Standing All Alone | Captured |

**Final result: 6/6 flags — 90 points — 100% completion.**

## 11. Flag references

The six flags below were submitted successfully. They are placed inside expandable spoiler sections so readers can choose whether to reveal them.

<details>
<summary>Flag 1 — Through the First Wall</summary>

~~~text
THM{the_portal_was_only_the_first_wall}
~~~

</details>

<details>
<summary>Flag 2 — Feed the Stream and See What It Builds</summary>

~~~text
THM{the_stream_compiles_what_you_feed_it}
~~~

</details>

<details>
<summary>Flag 3 — A Shell That Isn't a Shell</summary>

~~~text
THM{a_shell_that_isnt_a_shell}
~~~

</details>

<details>
<summary>Flag 4 — Out of the Box</summary>

~~~text
THM{the_socket_was_the_skeleton_key}
~~~

</details>

<details>
<summary>Flag 5 — Past the Last Wall</summary>

~~~text
THM{root_in_a_box_is_not_root_on_the_mountain}
~~~

</details>

<details>
<summary>Flag 6 — The One Service Standing All Alone</summary>

~~~text
THM{nothing_in_this_town_is_where_it_should_be}
~~~

</details>

## 12. Security lessons and remediation

| Security issue | Defensive measure |
|---|---|
| Server-Side Template Injection | Keep templates fixed; pass user input as data and avoid rendering untrusted template strings. |
| Unsafe filesystem paths | Validate path components, normalize paths, and restrict writes to approved directories. |
| Unsafe YAML processing | Use safe YAML loaders and validate the expected data structure. |
| Restricted-shell weaknesses | Enforce authorization outside the shell and remove dangerous utilities from restricted command sets. |
| Risky SUID executables | Audit privileged binaries, minimize SUID use, and review helper-program behaviour. |
| Exposed deployment interfaces | Require strong authentication, authorization, logging, and strict command allowlists. |
| Sensitive host mounts | Avoid mounting host paths unless required; use read-only and narrowly scoped mounts where possible. |
| Docker socket exposure | Do not expose the Docker daemon socket to ordinary application containers; use least-privilege alternatives. |
| Redis exposure | Restrict network reachability, require authentication where appropriate, and apply least-privilege access. |

The common theme is that small weaknesses can combine. A portal vulnerability, an unsafe file-processing worker, an over-permissive deployment interface, and access to a container runtime can create a much larger security problem when they are connected.

## 13. What I learned

1. **Enumeration matters.** A large port list needs structured investigation rather than random probing.
2. **Follow the data.** Tracing a file from upload to processing can reveal relationships between otherwise hidden services.
3. **Configuration files are valuable evidence.** They can explain internal service names, paths, and dependencies.
4. **Input handling matters beyond web forms.** Filenames, YAML documents, and telemetry fields can all become security-sensitive inputs.
5. **Restricted shells are not complete security boundaries.** The permitted programs and their features matter.
6. **Linux privileges require context.** SUID permissions and container root access must be evaluated alongside other controls.
7. **Container isolation can be weakened by mounts and runtime access.** In particular, Docker socket exposure deserves careful attention.
8. **Independent services matter.** Redis exposed a separate path to the final flag.

## Conclusion

SQ6: The Matryoshka was a challenging and valuable room because it required following a chain of connected systems rather than focusing on one standalone vulnerability.

The investigation began with a public-facing website and expanded into internal services, a telemetry pipeline, an SSH gateway, a deployment runner, container security boundaries, and Redis.

The most important lesson was to understand the relationship between each environment: what it can access, what it trusts, and where its security boundaries are.

Completing all six flags made this the second Hard-difficulty room in my Cypher Creek Side Quest journey.

**Six flags captured. Six different learning opportunities. One more step through the Cypher Creek investigation.**

---

## References

- [TryHackMe SQ6: The Matryoshka — walkthrough by Rajsegar Alagarathnam](https://medium.com/@RajPhantomVector/sq6-the-matryoshka-be94bff9ca3a)
- [TryHackMe SQ6: The Matryoshka — Aditya Cyber](https://adityacyber.in/blog/tryhackme-sq6-the-matryoshka)

*This write-up is based on an authorized TryHackMe lab and is intended for cybersecurity education. The target IP and internal addresses are lab-specific.*
