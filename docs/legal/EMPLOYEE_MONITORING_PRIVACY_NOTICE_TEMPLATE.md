# Employee Security-Monitoring Privacy Notice — Template

> **Template, not legal advice.** Each deploying organization is the data controller, adapts this notice to what it actually collects, has Thai counsel review it, and gives employees a Thai-language version before monitoring starts.

The Personal Data Protection Act B.E. 2562 (2019), section 23, requires the controller to tell data subjects, at or before collection, the purpose, the lawful basis, what is collected, how long it is kept, who receives it, the controller's contact details and their rights. A SIEM deployment collects employee activity data, so the deploying organization gives this notice to everyone whose devices, accounts or network traffic are monitored.

---

## [Organization name] — Notice on security monitoring of IT systems

**Controller:** [legal name, address]. **Data Protection Officer / contact:** [name, email, phone].

### 1. Why we monitor

To protect our systems, data and staff against cyber attacks, fraud and data leaks; to detect and investigate security incidents; and to meet our legal duties, including keeping computer traffic data (Computer Crime Act section 26) and notifying personal data breaches (PDPA section 37(4)).

### 2. Lawful basis

- Legitimate interests in securing our systems (PDPA section 24(5)). Our legitimate interest assessment is available on request.
- Legal obligations (PDPA section 24(6)) where the law requires us to keep or report data.

[Keep if any data is required by law, by your employment contract, or to enter into a contract with us, such as a system access agreement (PDPA section 23(2)):] You must provide [which data] because [the law, the contract term, or the contract it is needed to enter]. If you do not, [the consequence, for example: we cannot enter into the access agreement or give you access to company systems].

We do not use monitoring data to evaluate work performance or for purposes unrelated to security, except where the law requires it.

### 3. What we collect

Keep only the rows that match your configuration:

| Category | Examples | Source |
| :--- | :--- | :--- |
| Account and sign-in events | user ID, time, source IP, device, success or failure | identity provider, servers |
| Endpoint security events | process names, file changes on monitored paths, security alerts | endpoint agent / kernel probes |
| Network metadata | IP addresses, ports, domain names queried, connection times | network sensors, firewalls |
| Application security events | requests to protected applications, AI-assistant prompts flagged as risky (hashes or redacted previews) | application SDKs |

We do not intentionally collect message contents. [Keep only if automatic PII masking is enabled for this deployment; administrators can turn it off, so confirm the setting before issuing this notice:] The platform redacts known personal data patterns (for example national ID and card numbers) before storage. Sensitive data under PDPA section 26 is not a monitoring target.

### 4. How long we keep it

Security logs: [N] days in searchable storage and [N] days in tamper-evident archive, then deleted. Computer traffic data is kept for at least 90 days as Computer Crime Act section 26 requires. Data tied to an open investigation is kept until the case closes.

### 5. Who receives it

Our security team and named administrators (role-based access, every access audited); [managed security provider / processor, if any]; authorities when the law requires. [State any transfer outside Thailand and its safeguard, or "none".]

### 6. Your rights

You may ask to access or receive a copy of your data, have it corrected, object to processing based on legitimate interests (PDPA section 32), ask for restriction or deletion where the law allows, and complain to the Personal Data Protection Committee. Some requests may be refused where the data is needed to investigate an incident or meet a legal duty; we will explain why.

### 7. Contact

[DPO contact]. Last updated: [date].
