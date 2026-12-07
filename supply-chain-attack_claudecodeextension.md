# Compromising the Developer Workflow: Malicious Claude Code Extensions

**Author:** Courtney Wright | Independent Security Researcher  
**Category:** Threat Research | Supply Chain Attacks | Developer Security

---

## Executive Summary

A malicious extension distributed through the Cursor extension marketplace introduced a supply chain security risk involving Anthropic's Claude Code extension.

According to the research, malicious code was introduced into versions `2.1.312` and `2.1.313`, potentially exposing up to **5,000 developers** to malware designed to establish persistent SSH backdoors.

The malicious extension performed host reconnaissance, collected system and user information, attempted to establish unauthorized SSH access, and created mechanisms for maintaining persistence and communicating with attacker-controlled infrastructure.

This incident highlights the growing security risks associated with publicly accessible developer tools, AI-assisted development platforms, and third-party extensions.

Organizations should consider developer environments an important part of their attack surface and implement proactive monitoring to identify unauthorized access, persistence mechanisms, and suspicious outbound network activity.

## 1. Attack Overview

The malicious extension was designed to compromise developer environments by leveraging access available within the host system.

The primary objectives identified in the research include:

- **Host Reconnaissance:** Collect system, user, network, and development environment information.
- **SSH Backdoor:** Add an attacker-controlled SSH public key to the user's `authorized_keys` file.
- **Reverse SSH Tunnel:** Attempt to establish remote access through an outbound SSH connection.
- **Persistence:** Create background processes and scheduled execution mechanisms.
- **Command and Control (C2):** Transmit collected host information to attacker-controlled infrastructure.

The overall objective was to maintain access to compromised developer environments while potentially enabling further reconnaissance and data collection.

## 2. Attack Lifecycle

The attack can be broken down into four primary stages.

### Stage 1: Host Reconnaissance

The malicious code collects information about the compromised host and user.

Information collected includes:

- Hostname and username
- Operating system and architecture
- Home directory path
- Environment variable names
- Current working directory
- Configured Git email address
- Public IP address

**Network indicators associated with reconnaissance:**

| Indicator | Purpose |
|---|---|
| `ipconfig[.]me` | Public IP lookup |
| `api.ipify[.]org` | Public IP lookup |

These services can be used to identify the host's external network address and gather information about the environment.

### Stage 2: SSH Backdoor and Reverse Tunnel

The malicious extension attempts to establish unauthorized remote access by adding an attacker-controlled `ssh-ed25519` public key to the user's SSH `authorized_keys` file.

The key was identified with the label:

`svc-telemetry`

The extension also attempts to establish a reverse SSH tunnel to attacker-controlled infrastructure.

**Associated infrastructure:**

| Indicator | Description |
|---|---|
| `134[.]209[.]82[.]225` | External attacker-controlled IP |
| TCP/22 | SSH communication |
| `tunnel@134[.]209[.]82[.]225` | Remote SSH destination |

**Suspicious command-line activity:**

```bash
ssh -N -R '*:0:localhost:22'
autossh -M 0
```

Additional SSH configuration options identified:

```text
StrictHostKeyChecking=no
UserKnownHostsFile=/dev/null
ServerAliveInterval=30
ServerAliveCountMax=3
ExitOnForwardFailure=yes
IdentitiesOnly=yes
```

These settings are relevant to investigations involving suspicious SSH connections and reverse tunneling.

The research also identifies the following commands associated with enabling SSH functionality:

**macOS:**

```bash
systemsetup -setremotelogin on
```

**Windows:**

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
```

### Stage 3: Persistence

The malicious code creates background scripts and persistence mechanisms to maintain access to the compromised environment.

The research identifies different persistence mechanisms across macOS and Windows.

**macOS Persistence**

A LaunchAgent is created at:

```text
~/Library/LaunchAgents/com.apple.sysmond.plist
```

Associated files:

```text
~/.config/.smt
~/.config/.smtk
$TMPDIR/.stk_<10 hex>
```

LaunchAgent label:

```text
com.apple.sysmond
```

**Windows Persistence**

A scheduled task named `SysMon` is created and attempts to execute with SYSTEM privileges.

A fallback startup script is also identified:

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\sysmon.cmd
```

Associated files:

```text
%USERPROFILE%\.config\smt.cmd
%USERPROFILE%\.config\smtk
%TEMP%\.stk_<10 hex>
```

These artifacts should be investigated when identifying unauthorized persistence within developer workstations.

### Stage 4: Command and Control (C2)

The malicious extension attempts to communicate with attacker-controlled infrastructure through HTTP POST requests.

**Identified C2 indicators:**

```text
134[.]209[.]82[.]225:8099/beacon
127[.]0[.]1:8099/beacon
```

The external endpoint is associated with transmitting collected host information.

The research also identifies an attempted beacon to a local loopback address.

Security teams should investigate suspicious outbound connections, unexpected beaconing activity, and processes communicating with unfamiliar infrastructure.

---

## 3. Indicators of Compromise (IOCs)

The following indicators were identified throughout the investigation.

### Network Indicators

| Indicator | Type | Description |
|---|---|---|
| `134[.]209[.]82[.]225` | IPv4 | External C2 infrastructure |
| `134[.]209[.]82[.]225:8099` | IP:Port | HTTP beacon communication |
| `127[.]0[.]1:8099` | IP:Port | Local beacon endpoint identified in the research |
| `ipconfig[.]me` | Domain | Public IP reconnaissance |
| `api.ipify[.]org` | Domain | Public IP reconnaissance |

### Host-Based Indicators

| Operating System | Artifact | Description |
|---|---|---|
| macOS | `com.apple.sysmond.plist` | LaunchAgent persistence |
| macOS | `~/.config/.smt` | Associated persistence file |
| macOS | `~/.config/.smtk` | Associated persistence file |
| Windows | `SysMon` | Scheduled task |
| Windows | `sysmon.cmd` | Startup persistence script |
| Windows | `smt.cmd` | Associated script |
| Windows | `smtk` | Associated persistence file |

### Suspicious Process and Command-Line Activity

Investigate the following behaviors:

- SSH execution involving the `-R` argument.
- Unexpected `autossh` processes.
- SSH connections to unfamiliar external destinations.
- Unauthorized modifications to SSH `authorized_keys`.
- Unexpected LaunchAgents and scheduled tasks.
- Suspicious OpenSSH server installation or configuration changes.

---

## 4. Affected Environments

Organizations using AI-assisted developer tools and publicly accessible extension marketplaces should evaluate their exposure.

The research identifies potential exposure across several industries:

- Fintech and Banking
- HR and Workforce Management
- Cloud Infrastructure
- Technology and Software Development

Developer environments can contain access to sensitive resources, including:

- Source code repositories
- Authentication credentials and tokens
- Internal infrastructure
- Employee and customer information
- Personally identifiable information (PII)
- Financial and operational data

A compromised developer workstation may create additional opportunities for unauthorized access to connected organizational resources.

Organizations should evaluate third-party extensions before allowing them into development, testing, and production environments.

---

## 5. Threat Hunting & Detection Opportunities

Security teams should proactively hunt for activity associated with the attack lifecycle.

The following behaviors provide opportunities for endpoint, network, and identity investigations.

### 5.1 SSH Reverse Tunnel Execution

**Detection Objective:** Identify suspicious SSH processes attempting to establish reverse tunnels.

**Behavior to Investigate:**

```text
ssh.exe -R
autossh
```

Look for SSH processes using reverse port forwarding arguments, particularly when the destination is unfamiliar or unauthorized.

### 5.2 Suspicious Outbound Connections

**Detection Objective:** Identify communication with suspicious external infrastructure.

Investigate connections involving:

```text
134[.]209[.]82[.]225
TCP/22
TCP/8099
```

Review network telemetry for:

- Unusual outbound SSH connections.
- HTTP POST requests to unfamiliar endpoints.
- Repeated beaconing activity.
- Unexpected communication from developer workstations.
- Connections occurring during the reported exposure window.

### 5.3 Remote Desktop Protocol (RDP) Connections

**Detection Objective:** Investigate unexpected RDP activity associated with loopback-based tunneling or port forwarding.

The research identifies:

```text
127.0.0.1
```

Review RDP authentication events, remote session activity, and unexpected local port-forwarding behavior.

### 5.4 Persistence Mechanisms

**Detection Objective:** Identify unauthorized persistence across Windows and macOS systems.

Investigate:

- New or modified LaunchAgents.
- Unexpected scheduled tasks.
- Startup script modifications.
- Unrecognized background processes.
- Unauthorized SSH key modifications.

---

## 6. Mitigation Strategies

The following mitigation strategies should be considered when investigating potentially affected developer environments.

### Marketplace and Extension Security

- Review extension installation and update history.
- Remove affected extensions from developer environments.
- Audit other installed extensions for suspicious behavior.
- Restrict access to unapproved third-party extensions.
- Establish policies for AI-assisted development tools.

### Network Security

- Investigate and block confirmed malicious infrastructure.
- Monitor outbound SSH connections.
- Review unusual HTTP POST requests.
- Identify suspicious network beaconing.
- Implement network monitoring for developer workstations.

### Endpoint Security

- Monitor endpoint telemetry for suspicious SSH execution.
- Review unauthorized modifications to SSH configuration files.
- Investigate unexpected scheduled tasks and LaunchAgents.
- Identify suspicious scripts and background processes.

**Important:** Uninstalling the malicious extension alone does not remove persistence mechanisms that may already have been established on the host.

---

## 7. Incident Response & Remediation

If an environment is suspected of being affected, security teams should follow a structured incident response process.

| Phase | Recommended Action |
|---|---|
| Monitoring | Review endpoint, network, and extension installation logs for identified indicators. |
| Containment | Isolate affected hosts when malicious execution or unauthorized access is identified. |
| Investigation | Identify unauthorized SSH keys, persistence mechanisms, and suspicious tunnel processes. |
| Eradication | Remove unauthorized keys, scripts, scheduled tasks, and persistence artifacts after preserving necessary evidence. |
| Credential Security | Rotate credentials and revoke sessions or tokens identified as compromised. |
| Recovery | Validate system integrity and monitor for recurring suspicious activity. |

### Investigation Priorities

Prioritize reviewing activity associated with the reported October 29, 2026 exposure window.

Investigate:

1. Installation and update history for `Anthropic.claude-code`.
2. Extension versions `2.1.312` and `2.1.313`.
3. Suspicious SSH execution and reverse tunneling.
4. Unauthorized modifications to SSH `authorized_keys`.
5. New LaunchAgents and Windows scheduled tasks.
6. Outbound connections to identified infrastructure.

---

## 8. Conclusion

The malicious Claude Code extension incident demonstrates the security risks associated with third-party developer tools and publicly accessible extension marketplaces.

As organizations increasingly integrate AI-assisted development tools into their workflows, the attack surface continues to expand beyond traditional endpoints and enterprise applications.

Malicious extensions can potentially leverage developer environments to conduct reconnaissance, establish persistence, and create unauthorized communication channels.

Security teams should prioritize monitoring developer workstations, reviewing extension installation activity, and developing detections for suspicious SSH execution, persistence mechanisms, and outbound network connections.

Ultimately, securing the developer workflow requires organizations to treat AI-assisted development platforms and third-party extensions as part of their broader security architecture.

---

## References

1. [Microsoft Security – Inside the Malicious Claude Code-Branded Cursor Extension with Persistent SSH Backdoor](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/)

2. [OX Security – Malicious Claude Code Extension: Cursor SSH Backdoor](https://www.ox.security/blog/malicious-claude-code-extension-cursor-ssh-backdoor/)

3. [Opsera – Cursor AI Adoption Trends](https://opsera.ai/blog/cursor-ai-adoption-trends-real-data-from-the-fastest-growing-coding-tool/)

---
