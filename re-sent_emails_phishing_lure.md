# The Hidden Attack Surface: Personal-to-Corporate Email Redirection

## Overview

Threat actors leverage various techniques to exploit employee-configured email routing mechanisms to facilitate phishing campaigns. Employees may configure automated redirection or re-sending rules within their personal email accounts, allowing messages to be automatically delivered to their corporate inboxes.

Although these configurations may be intended for convenience, they introduce an overlooked attack surface that can expose organizations to phishing, credential theft, and other email-based threats.

## Attack Capabilities

At the time of the investigation, findings across 37 organizations revealed that 380 of more than 7,000 re-sent emails were identified as malicious and contained hidden text. Approximately 90% of the malicious emails successfully bypassed email security gateways and were delivered to corporate inboxes.

Unlike traditional email forwarding, re-sending mechanisms can preserve the original sender's identity without introducing conventional forwarding indicators. Consequently, when a recipient responds to the message, their reply may be directed to the original malicious sender.

The re-sent email retains its original `From` header while leveraging the trusted mail infrastructure of a legitimate public email provider for delivery.

Depending on the message configuration and provider implementation, email authentication mechanisms may remain valid:

- **DomainKeys Identified Mail (DKIM):** The original DKIM signature may remain valid when signed message components are not modified during the relay process.
- **Sender Policy Framework (SPF):** The re-sending provider may utilize the Sender Rewriting Scheme (SRS) to modify the envelope sender, allowing SPF validation against the provider's authorized mail infrastructure.
- **Domain-based Message Authentication, Reporting, and Conformance (DMARC):** DMARC may continue to pass when a valid SPF or DKIM authentication result aligns with the original `From` domain.

Successful email authentication does not necessarily indicate that an email is benign. Threat actors can exploit the trust associated with legitimate email infrastructure to increase the likelihood of successful delivery.

### Automatic Forwarding vs. Re-sending

Automatic forwarding and re-sending are distinct email-routing mechanisms that handle message headers, sender identity, and authentication differently.

| Characteristic | Automatic Forwarding | Re-sending / Redirection |
|---|---|---|
| Sender identity | May reflect the forwarding account | Can preserve the original sender |
| Message headers | May introduce forwarding indicators | May introduce `Resent-*` headers |
| Reply behavior | Depends on the forwarding mechanism | May direct replies to the original sender |
| Authentication | May be affected by message modifications | May preserve existing authentication |
| Security implications | Potential unauthorized data exposure and phishing delivery | Potential abuse of trusted infrastructure and detection gaps |

Although both mechanisms introduce security risks, re-sending presents distinct challenges for security teams because of its ability to preserve the original sender's identity and message characteristics.

## Hidden Text Salting and AI-Driven Security Risks

Organizations increasingly rely on artificial intelligence (AI) to support internal communications, automate workflows, and enhance email security operations. AI-driven email security solutions analyze message content and classify emails as malicious, spam, or benign.

[Hidden text salting](https://blog.talosintelligence.com/too-salty-to-handle-exposing-cases-of-css-abuse-for-hidden-text-salting/) is a defense evasion technique that involves programmatically inserting visually concealed HTML content into an email body. This technique can interfere with automated content analysis, disrupt classification mechanisms, and potentially evade security detections.

As organizations adopt AI-powered assistants and autonomous agents, emails can be processed, stored, retrieved, and acted upon without direct human interaction.

When a malicious email is delivered to an unmonitored or dormant mailbox, downstream AI applications or automated integrations may inadvertently ingest its content into connected data stores or knowledge bases accessible to large language models (LLMs).

This introduces additional security concerns, including:

- Indirect prompt injection
- Knowledge base contamination
- Manipulation of automated workflows
- Unauthorized disclosure of sensitive information
- Unintended execution of automated actions

The resulting attack surface extends beyond traditional phishing, as malicious content may influence internal systems without requiring direct employee interaction.

## Email Redirection Configuration

The following example demonstrates how an individual can configure an automated email redirection rule within a personal Microsoft Outlook account.

<img width="1622" height="970" alt="image" src="https://github.com/user-attachments/assets/68ba3642-324a-4ce1-80cc-e8f107b7806d" />

Once configured, incoming messages may be automatically redirected to a corporate mailbox through the personal email provider's infrastructure.

As messages traverse mail servers and security gateways, authentication mechanisms evaluate sender authorization, message integrity, and domain alignment. However, successful authentication alone does not establish the legitimacy or safety of the message's content.

## Investigating Resent-* Headers

From a threat hunting and detection engineering perspective, `Resent-*` headers can provide valuable contextual information when investigating redirected email traffic.

The following header fields are particularly relevant:

| Header Field | Description | Investigative Value |
|---|---|---|
| `Resent-From` | Identifies the address associated with reintroducing the message into the mail transport system. | Helps identify the potential re-sending account. |
| `Resent-To` | Identifies the intended recipient of the re-sent message. | Helps identify the destination corporate mailbox. |
| `Resent-Date` | Indicates when the message was re-sent. | Supports timeline reconstruction. |
| `Resent-Sender` | Identifies the agent responsible for re-sending the message, when applicable. | Provides additional sender attribution context. |

These headers can assist security analysts in identifying potential email redirection activity, reconstructing message delivery paths, and investigating the relationship between personal and corporate email accounts.

However, `Resent-*` headers should not be treated as independently verified evidence. Analysts should correlate these fields with trusted `Received` headers, authentication results, and available mail transport telemetry.

Organizations that do not explicitly monitor re-sent email traffic may introduce visibility gaps within their email security architecture.

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/b5908cd2-4a02-4cb7-bf9d-48879e1a3239" />

## Mitigation and Detection Strategies

Organizations should implement proactive security controls that address email routing, message inspection, identity lifecycle management, and downstream integrations.

### 1. Identify Re-sent Email Traffic

Inspect relevant email headers and transport metadata, including:

- `Resent-From`
- `Resent-Sender`
- `Resent-To`
- `Resent-Date`
- SMTP envelope sender
- `Return-Path`
- `Authentication-Results`
- `Received` headers

Correlate these fields to identify suspicious or unauthorized email-routing activity.

### 2. Identify Personal-to-Corporate Email Routing

Identify recurring email delivery patterns originating from personal email accounts and public email providers.

Establish behavioral baselines and investigate unauthorized or anomalous redirection activity.

### 3. Strengthen Identity Lifecycle Management

Incorporate mailbox security reviews into employee onboarding and offboarding procedures.

Review and manage the following configurations:

- Mail routing and transport rules
- Forwarding and redirection rules
- Email aliases
- Mailbox delegates
- Dormant and inactive mailboxes
- Downstream applications and integrations
- AI-powered assistants and automated workflows

Ensure that unnecessary mailbox access, routing configurations, and integrations are removed or disabled during offboarding.

### 4. Validate Re-sending Sources

Investigate the source of re-sent messages and validate the business justification for email redirection with the associated employee.

Where appropriate, restrict unauthorized personal-to-corporate email routing.

### 5. Detect Hidden Text and Abnormal Email Content

Inspect email bodies and underlying HTML structures for potential defense evasion techniques, including:

- Hidden text salting
- Visually concealed HTML elements
- Suspicious CSS properties
- Abnormal message formatting
- Discrepancies between rendered and underlying email content

### 6. Secure AI-Driven Email Integrations

Treat externally sourced email content as untrusted data when processed by AI assistants or automated agents.

Implement appropriate security boundaries, content inspection, access restrictions, and human approval requirements for sensitive automated actions.

## Conclusion

Re-sent email phishing campaigns exploit the inherent trust associated with legitimate email providers and authenticated mail infrastructure. By preserving original sender information and potentially maintaining valid authentication results, these messages can appear legitimate while introducing malicious content into corporate environments.

As organizations increasingly adopt AI-driven workflows and automated communication platforms, the potential impact extends beyond traditional employee-targeted phishing. Security teams must continuously monitor email-routing behavior, conduct proactive threat hunts, investigate anomalous message headers, and identify unauthorized mailbox configurations.

**Email authentication establishes trust in aspects of message delivery and sender identity—not necessarily in the intent or safety of the message itself.**

## Reference
- [Roni Yehanov The Risk of Consumer-to-Corporate Re-Sent Emails](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/?utm_campaign=u42+research_resent-phishing&utm_source=twitter&utm_medium=social&utm_content=1796398094)
- [Omid Mirzaei Too salty to handle: Exposing cases of CSS abuse for hidden …](https://blog.talosintelligence.com/too-salty-to-handle-exposing-cases-of-css-abuse-for-hidden-text-salting/)

# [Comic Skit Visual: How Re-sent Emails Works](https://github.com/iamcybher808/lab-blog-walkthroughs/blob/main/How_Redirected_Re-Sent_Emails_Fool_Work_Environments.pdf)
### Description visual of how re-sent emails are configured by employees where attackers can leverage to send phishing lures. 
<img width="2000" height="1125" alt="image" src="https://github.com/user-attachments/assets/4545febb-cfb2-4e3a-ba24-9a946b4839fe" />
<img width="2000" height="1125" alt="image" src="https://github.com/user-attachments/assets/eb8b31ee-f0fd-425e-b8d0-f28b3bf422a5" />
<img width="2000" height="1125" alt="image" src="https://github.com/user-attachments/assets/a74fd6c5-5ee2-4979-97ba-b12e54e782e5" />
<img width="2000" height="1125" alt="image" src="https://github.com/user-attachments/assets/b21634d7-d1be-4bf9-bf86-c6d6945b38a4" />
<img width="2000" height="1125" alt="image" src="https://github.com/user-attachments/assets/46f8a9ef-c01a-4f92-a977-15aa2bf560bf" />

