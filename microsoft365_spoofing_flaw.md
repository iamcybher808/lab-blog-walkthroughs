# **Trusted but Deceived: Investigating the Microsoft 365 Spoofing Flaw**

<p align="center"> <img width="428" height="240" alt="On Fire Lol GIF" src="https://github.com/user-attachments/assets/2aab8cae-7b28-4898-9562-c9b81d298483" />

Within the cyber landscape, it’s becoming easier for attackers to impersonate legitimate brands to send malicious emails. Attackers have leveraged brands within various industries, such as software-as-a-service (SAAS) platforms, aviation, finance, and hospitality, in an active email campaign that weaponizes Microsoft 365 to bypass email authentication methods and deliver emails. 

How Its Done:
When an attacker gained access to a Microsoft 365 tenant, there was the ability to exploit the enhanced filtering in Exchange Online Protection to send legitimate emails on behalf of another organization’s domain and relays them via Microsoft’s outbound mail infrastructure. 

What This Does: 
This allows the attacker to blend in with security defenses. They are able to send emails from a tampered Microsoft 365 tenant that appears to be legitimate. The attacker does not own the tenant. Emails sent out pass authentication checks such as SPF and DMARC if configured correctly with inbound connectors. 

### **Attacker Workflow Breakdown**

| **Step** | **Phase & Actor** | **Mechanism & Action** |
| --- | --- | --- |
| **1** | **Account & Connector Setup** *(Attacker Infrastructure)* | The attacker sets up a free Microsoft 365 tenant and connects their own custom mail server using an on-premise connector. |
| **2** | **SPF Header Forgery** *(Mail Relay / Filtering)* | A forged SPF header is injected into the outbound email. Microsoft's enhanced filtering evaluates and incorrectly passes the SPF check. |
| **3** | **ARC Seal & Outbound Relay** *(Microsoft 365 Infrastructure)* | Microsoft authenticates the message internally, applies its **Authenticated Received Chain (ARC) seal**, and relays the email via Microsoft outbound servers. |
| **4** | **Trusted Delivery to Victim** *(Victim Mailbox)* | The recipient's mail system observes an email originating from trusted Microsoft IP ranges with a valid ARC seal, marking the malicious message as safe. |

<img width="2048" height="1034" alt="image" src="https://github.com/user-attachments/assets/1e41e665-b4d0-42f5-8acf-6a8f40e673f8" />

The Microsoft on-premises inbound connector (-ConnectorType OnPremises) is for hybrid organizations to operate their own mail servers. Exchange automatically views the servers as internal to the organization. If the attacker sets up a virtual private server (VPS) as one of their services, then it's game over.  

### **Email Spoofing Campaigns Timeline Summary**

| **Date** | **Event / Campaign** | **Key Details & Impact** |
| --- | --- | --- |
| **July 2024** | **EchoSpoofing Campaign** | Cybersecurity firm Guardio reported a massive email spoofing campaign named **EchoSpoofing**. The campaign exploited an email routing misconfiguration in vendor Proofpoint to spoof millions of emails impersonating major brands such as Best Buy, IBM, Nike, and Walt Disney. |
| **October 2026** | **SoftSeal Campaign Launched** | A new campaign named **SoftSeal** was launched, sending tens of millions of authenticated spoofed emails across enterprise targets. |
| **November 9, 2026** | **SoftSeal Disclosure** | Security disclosure of SoftSeal activity was published, identifying compromised tenant infrastructure and malicious routing patterns. |
| **December 6, 2026** | **Microsoft Fix & Remediation** | Microsoft released an out-of-band security update for **Microsoft Defender for Office 365** and took direct enforcement action against the malicious tenants used in the attack. |

<img width="2048" height="953" alt="image" src="https://github.com/user-attachments/assets/f7d4df28-4304-481f-a6c9-0ff7d7963052" />

Mitigation:
Microsoft has implemented a containment rule worldwide in Microsoft Defender for Office 365 that causes emails that appear to be spoofed to fail authentication checks. 

Although the timeline shows this to be dated back to 2024. Currently, we are seeing reoccurring attacks that attackers are leveraging for their objectives. Its important for teams to understand their environment even if you do set up your environment correctly. Sometimes, there are loop holes that attackers can bypass. 

Resources:
1. [Configure mail flow using connectors in Exchange Online](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/use-connectors-to-configure-mail-flow)
2. [Microsoft 365 Flaw Let Attackers Spoof Over 100 Brands and Bypass Email Authentication](https://thehackernews.com/2026/12/microsoft-365-flaw-let-attackers-spoof.html?m=1)
