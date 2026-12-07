# Purple Team Rules of Engagement (RoE) & Written Authorization — Template

> **Template, not legal advice.** Have Thai counsel review the completed document before any exercise. Prepare a Thai-language counterpart for signature.

Attack simulation against systems you are not authorized to access can be an offence under the Thai Computer Crime Act B.E. 2550 (2007, as amended B.E. 2560): sections 5–8 (accessing a computer system or data protected by access measures, disclosing those measures, intercepting data), sections 9–10 (damaging or altering data, disrupting a computer system), section 12 (aggravated cases, including systems tied to national security or critical services) and section 13 (distributing tools made for these offences). This RoE is the written authorization that makes each listed activity *authorized*. Anything not listed is out of scope.

No exercise starts until sections 1–7 and the clean-up plan (8a) are complete and section 9 is signed. The removal confirmation (8b) is completed after the window closes.

## 1. Parties

| Role | Name | Organization | Contact |
| :--- | :--- | :--- | :--- |
| System owner (authorizing) | | | |
| Exercise lead (red / purple) | | | |
| Blue team / SOC lead | | | |
| Emergency stop contact (24/7) | | | |

## 2. Purpose

State the detection or response capability being tested (for example: "validate that Sigma rule *X* and the SOAR approval gate fire on technique T1003.001 in the lab segment").

## 3. Scope

| In scope (hosts, IP ranges, accounts, applications) | Out of scope (explicitly excluded) |
| :--- | :--- |
| | Production customer data, third-party systems, systems of other tenants, OT/ICS actuation |

- Environment: isolated lab / staging / production (choose one; production needs the system owner's separate signature in section 9).
- Third-party cloud or SaaS targets: attach the provider's penetration-testing permission or policy reference.

## 4. Permitted and prohibited techniques

| Permitted (list ATT&CK IDs and tools) | Prohibited |
| :--- | :--- |
| | Destructive actions (data deletion or encryption outside lab copies), denial of service, social engineering of staff not named in section 1, exfiltration of real personal data, persistence left after the window |

Synthetic payloads only: exercise traffic is tagged `[SYNTHETIC]` so it is distinguishable in the SIEM and excluded from production statistics.

## 5. Window and communication

- Start / end (date, time, time zone):
- Check-in cadence and channel:
- **Stop conditions:** any unexpected production impact, discovery of real compromise, access to real personal data, or a request from any party in section 1. The exercise lead stops immediately and notifies the emergency contact.

## 6. Personal data (PDPA)

- Is personal data processed during the exercise? If yes, record the lawful basis (normally legitimate interest, PDPA section 24(5)) and attach the LIA from [`LIA_DPIA_TEMPLATE.md`](LIA_DPIA_TEMPLATE.md).
- Employees whose activity is monitored have received the notice in [`EMPLOYEE_MONITORING_PRIVACY_NOTICE_TEMPLATE.md`](EMPLOYEE_MONITORING_PRIVACY_NOTICE_TEMPLATE.md).
- Exercise evidence is retained for: ___ days, then deleted. Any real personal data encountered is not copied out of the target system.

## 7. Findings and evidence handling

- Findings go to: (named recipients only).
- Evidence storage location and access control:
- Disclosure outside the parties needs the system owner's written consent.

## 8. Clean-up

**8a. Clean-up plan (before the start).** List every account, implant, rule change or file the exercise may create, and who removes each one.

**8b. Removal confirmation (after the window).** Confirm that each item in 8a, and anything else the exercise created, was removed. Signed by the red team lead and the system owner, with the date.

## 9. Signatures

| Role | Name | Signature | Date |
| :--- | :--- | :--- | :--- |
| System owner (authorizing) | | | |
| Production approval (only if section 3 includes production) | | | |
| Exercise lead | | | |
| Blue team / SOC lead | | | |
