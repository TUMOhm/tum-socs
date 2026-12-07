# Legitimate Interest Assessment (LIA) & Data Protection Impact Assessment (DPIA) — Template

> **Template, not legal advice.** Completed by the deploying organization (the controller) with its DPO, and reviewed by Thai counsel. Repeat it when monitoring scope changes (new data sources, kernel probes, AI analysis, cross-border storage).

Security monitoring of employees usually relies on legitimate interests (PDPA section 24(5)). That basis requires the controller's interest not to be overridden by the data subjects' rights, and employees may object (section 32), so the controller should document the balance. The PDPA does not name a DPIA as a general duty, but section 37(1) requires appropriate security measures, and a DPIA is the standard way to show monitoring is proportionate and secured.

## Part A — Legitimate Interest Assessment

### A1. Purpose test

| Question | Answer |
| :--- | :--- |
| What interest is pursued? (e.g. detecting intrusions, ransomware and data leaks) | |
| Is it lawful, specific and real (not speculative)? Evidence: threat assessments, incidents, regulatory duties | |
| Who benefits (organization, employees, customers)? | |

### A2. Necessity test

| Question | Answer |
| :--- | :--- |
| Is each data source needed for the purpose? List sources and why (map to `docs/legal/EMPLOYEE_MONITORING_PRIVACY_NOTICE_TEMPLATE.md` section 3) | |
| Could a less intrusive option achieve it (metadata instead of content, sampling, shorter retention, pseudonymized analysis)? Why or why not | |
| Which platform minimization features are on? (PII sanitizer, AI-guard preview redaction or hash-only mode, per-tenant isolation, retention limits) | |

### A3. Balancing test

| Question | Answer |
| :--- | :--- |
| Would employees reasonably expect this monitoring? (notice given, policy signed, comparable industry practice) | |
| Possible impact on employees (privacy intrusion, chilling effect, misuse for performance management) | |
| Safeguards (role-based access, WORM audit of every analyst query, no performance use, DPO review, objection handling) | |
| Conclusion: does the interest override the employees' rights? Signed by DPO | |

## Part B — Data Protection Impact Assessment

### B1. Processing description

Systems monitored, data categories, volume, data flow (collector → SIEM → storage → AI analysis → alerts), processors and any transfers outside Thailand.

### B2. Risks

| Risk | Likelihood (L/M/H) | Severity (L/M/H) | Mitigation | Residual |
| :--- | :--- | :--- | :--- | :--- |
| Unauthorized analyst access to employee activity | | | RBAC, MFA, audited queries | |
| Personal data sent to an external AI provider | | | Local model or PII sanitization before prompts; provider DPA | |
| Excessive retention | | | Retention policy enforced by storage tiering | |
| Breach of the SIEM itself | | | Encryption, tamper-evident ledger, 72-hour breach procedure (PDPA section 37(4)) | |
| Function creep (use for HR performance decisions) | | | Written purpose limitation; access reviews | |

### B3. Breach readiness

Who decides whether a breach must be reported to the PDPC, and who sends the notification without delay and, where feasible, within 72 hours of becoming aware of it (section 37(4)), and whether affected people must be told because the risk is high; where the incident record is kept.

### B4. Sign-off

| Role | Name | Decision | Date |
| :--- | :--- | :--- | :--- |
| DPO | | | |
| System owner | | | |
| Next review date | | | |
