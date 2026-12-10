## Introduction
<p align="center"> <img width="900" height="520" alt="image" src="https://github.com/user-attachments/assets/715a6749-8572-461c-b141-26b5f2179267" />

Imagine an invisible intruder silently reading every sensitive financial email in your organization, patiently lurking like a wild predator waiting for the perfect moment to execute a high-dollar wire fraud—all without raising a single standard antivirus alert.

In this step-by-step investigation guide, we will walk through a real-world scenario to discover how security analysts use Microsoft 365 Unified Audit Logs (UAL) to detect, trace, and contain a stealthy Business Email Compromise (BEC) attack. This is a walkthrough investigation from the [Blue Cape Security](https://bluecapesecurity.com/#training) platform (this course is no longer active). 

By completing this lesson, you will be able to:

* **Define Unified Audit Logs (UAL)** and navigate log latency and retention constraints across different licensing tiers.
* **Analyze user activity telemetry** within tools like Timeline Explorer to identify suspicious mailbox access patterns.
* **Filter audit operations** for PowerShell cmdlets to unmask hidden email forwarding rules used for attacker persistence.
* **Leverage Open-Source Intelligence (OSINT)** for IP geolocation and execute proper Incident Response (IR) containment steps.

<img width="2000" height="1116" alt="image" src="https://github.com/user-attachments/assets/d51318bd-da7a-45fe-83e5-cd260cf5a8f2" />

## Understanding Unified Audit Logs and Telemetry Latency

To defend a cloud environment, you must first understand where security artifacts live. In Microsoft 365, the **Unified Audit Log (UAL)** acts as the central repository for user and administrative telemetry. It aggregates events across core cloud services, including **Exchange** (email activity), **SharePoint**, **Microsoft Teams**, and **Entra ID** (formerly Azure Active Directory, which records authentication attempts and credential usage).

When conducting threat hunting or incident response, two critical constraints govern your investigation: **log population latency** and **log retention windows**.

### Log Population Latency

Logs do not always appear instantaneously. As an investigator, you must exercise patience while the platform processes and generates records:

* **Exchange and SharePoint events:** Can take up to **60 minutes** to populate in the audit log.
* **Entra ID sign-in events:** Can take up to **24 hours** to fully register.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/645d8a25-1f64-4817-9e60-ebf3ee3b1da3" />

Proactive threat hunters often spot suspicious activity during routine checks before an automated alert fires, while reactive Incident Response (IR) and SOC analysts triage events after alert generation.

### Log Retention Windows

Your ability to investigate historical breaches depends heavily on your organization's licensing level:

* **E3 / Business Premium:** Logs are retained for **180 days**.
* **E5:** Logs are retained for **1 year**.
* **Microsoft Sentinel Data Lake / Supplemental Licensing:** Logs can be preserved for up to **10 years**.

During a high-pressure incident, knowing your retention window prevents lost evidence and helps you strategic frame your timeline search.

<img width="2752" height="1536" alt="image" src="https://github.com/user-attachments/assets/c35a82f6-8bf3-4f53-95a1-e0139233435a" />

## Investigating Mailbox Access and Anomaly Detection

Once UAL data is exported into offline tools like **Timeline Explorer**, threat hunters inspect operation logs to establish normal baseline behavior versus malicious anomalies.

Consider the target user in our case study: `jsmith@4fkx4f.onmicrosoft.com`. When reviewing mailbox telemetry, an entry with the operation **MailItemsAccessed** indicates that email content was read or bound to an external client.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/ec82280e-01ea-42cb-968f-a8f4f5a969f9" />

### The Stalking Threat Actor

Attackers who compromise a mailbox rarely exfiltrate all data immediately. Much like a cheetah lurking in the wild waiting for vulnerable prey, a sophisticated BEC adversary monitors the mailbox quietly. They wait for high-value targets—such as pending vendor invoices, wire transfer instructions, or payroll updates—before striking.

### Analyzing Client Context and User Agents

When triaging mailbox access entries, pay close attention to the **User-Agent** string and **Client IP Address**:

* **Legitimate Access Scenarios:** An employee might log into email via home Wi-Fi on a personal phone (**Mobile Access**), connect at a public cafe over cellular data (**Remote Access**), or work from a managed company laptop (**Corporate Access**). Each generates distinct, identifiable user agents and IP addresses.
* **Suspicious Anomaly:** An event recorded with a missing or blank User-Agent string, or displaying an unexpected foreign IP address, is a major red flag indicating automated scripts or unauthorized third-party mail clients.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/1ca45bc7-4a12-48ac-90dc-4bcd5373b9f6" />

## Uncovering Stealthy Persistence via Malicious Inbox Rules

To maintain access without constantly logging into the victim's account, threat actors frequently configure auto-forwarding inbox rules. This ensures that any incoming financial emails are silently redirected to an attacker-controlled external address.

### Filtering for Inbox Rule Cmdlets

To uncover persistence in UAL data, filter the `Operations` column for Exchange management actions:

* **New-InboxRule**: Creates a brand-new processing rule within the mailbox.
* **Set-InboxRule**: Modifies an existing rule.
* **Remove-InboxRule**: Deletes a rule (often used by attackers to erase tracks after exfiltration).

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/173bd849-068c-40bb-b34e-bf7caa5012a4" />

### Analyzing Audit Payload Parameters

In our investigation of `jsmith@4fkx4f.onmicrosoft.com`, filtering for `New-InboxRule` yields five distinct entries. Inspecting the detailed audit payload parameters reveals the smoking gun:

* **Name**: `Forwarding`
* **ForwardAsAttachmentTo**: `abadguy@protonmail.com`
* **SubjectOrBodyContainsWords**: `["Invoice", "payment", "accounts payable", "ABA routing"]`
* **AlwaysDeleteOutlookRulesBlob**: `False`

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/9242502e-06c8-47d7-b8dc-efa83adae5ff" />

This single audit record confirms that the attacker created an automated exfiltration pipeline targeting sensitive financial keywords and forwarding matching messages directly to an external ProtonMail address.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/723bc271-55f8-4721-aa14-c7932e1c0e7f" />

## OSINT Geolocation and Incident Containment Workflows

Once malicious rule creation is confirmed, the analyst must correlate authentication records to identify the attacker's infrastructure and swiftly contain the breach.

### OSINT IP Analysis

Cross-referencing the Entra ID logon logs (`UserLoggedIn` and `UserLoginFailed`) for `jsmith@4fkx4f.onmicrosoft.com` isolates a suspicious originating IP address: **193.176.211.183**.

Submitting this IP to Open-Source Intelligence (OSINT) tools like **AbuseIPDB** and **Geolocation services** reveals key threat context:

* **Geographic Location:** Hong Kong
* **ISP / Usage Type:** Data Center / Web Hosting / VPN Consumer
* **Proxy Provider:** ExpressVPN

Unless John Smith has verified business travel to Hong Kong matching this precise window, the combination of hosting provider IPs and secret forwarding rules confirms an active BEC compromise.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/15c5da66-d860-4464-8442-c46220318883" />

### Executing the Incident Response Lifecycle

Following standard Incident Response (IR) frameworks, containment, eradication, and recovery steps must be executed immediately:

1. **Revoke Active Sessions:** Invalidate all active OAuth access tokens in Microsoft Entra ID to immediately disconnect any live attacker sessions.
2. **Reset User Credentials:** Change the user's password to prevent re-authentication.
3. **Remove Malicious Rules:** Delete the covert `ForwardAsAttachmentTo` rule from Exchange.
4. **Enforce Policy Controls:** Review company acceptable use policies and restrict tenant-wide external auto-forwarding rules to neutralize future Adversary-in-the-Middle (AiTM) phishing tactics.

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/c5ccf088-5014-4f60-97c7-65bac34750bc" />

## Summary

Investigating cloud-based Business Email Compromise requires combining audit log analysis, operational timeline filtering, OSINT enrichment, and rapid remediation. By leveraging Microsoft 365 Unified Audit Logs, threat hunters can uncover covert persistence mechanisms and safeguard organizational assets.

### Key Takeaways

* **Unified Audit Logs (UAL)** capture critical event telemetry across Exchange, SharePoint, Teams, and Entra ID, though generation delays can take up to 60 minutes for Exchange and 24 hours for Entra ID.
* **Log Retention** varies significantly by tier (180 days for E3/Business Premium vs. 1 year for E5), dictating how far back an investigation can go.
* **MailItemsAccessed** and **User-Agent strings** help distinguish routine multi-device access from malicious unauthorized mailbox monitoring.
* **PowerShell Inbox Rule Operations** (`New-InboxRule`) are prime locations for discovering stealthy exfiltration rules forwarding sensitive emails to external domains.
* **Remediation** requires revoking active Entra ID user sessions, resetting passwords, purging malicious rules, and enforcing external email forwarding restrictions.

### Resources
1. [Microsoft Audit Logs](https://learn.microsoft.com/en-us/purview/audit-log-activities?source=post_page-----6e5c2d979cf6)
2. [Presentation PowerPoint M365 BEC](https://github.com/iamcybher808/lab-blog-walkthroughs/blob/1c51a2d7c86b925921f42416fe5bc50896e3fe001762369d2750e909aa1ce1a8/M365BEC-BCWT.pdf)

