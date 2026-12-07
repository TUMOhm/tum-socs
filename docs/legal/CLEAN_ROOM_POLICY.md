# Clean-Room & OSS License Hygiene Policy

**Status:** Mandatory for every contribution. **Enforced by:** `scripts/license-hygiene.py` (CI job "Helm, Scripts & Stress Harness Validation").

TUM-OpenSIEM is licensed AGPL-3.0-or-later (core) and Apache-2.0 (`Tum.Log`). Code under the GNU GPL version 2 *only* cannot be combined with either, and Wazuh (manager, agent, ruleset and decoders) is distributed under GPLv2. Features that match Wazuh behaviour ("Wazuh-parity") are welcome; Wazuh material is not.

## 1. Banned material

| Banned | Why | What to do instead |
| :--- | :--- | :--- |
| Copying, translating or paraphrasing Wazuh source code, rules (`<group><rule id=...>` XML) or decoders (`<decoder name=...>`) | GPLv2-only; incompatible with AGPLv3/Apache-2.0 | Write the behaviour from public specifications (RFCs, vendor log formats, MITRE ATT&CK) as C# decoders or Sigma rules |
| Wazuh packages or container images (`wazuh/*`, any NuGet/npm package named `wazuh`) | Pulls GPLv2 code into the distribution | Use the platform's own collectors and decoders |
| Any file carrying a `Copyright ... Wazuh` line or a GPL-2.0-only header (`SPDX-License-Identifier: GPL-2.0-only`, "GNU General Public License, version 2" without "or later") | Marks GPLv2-only provenance | Remove the file; reimplement clean-room |

The gate fails CI on any of the above. It does **not** flag the word "Wazuh" in comments or docs that describe feature parity.

## 2. Clean-room process (when matching an existing product's behaviour)

1. **Specify from public sources only.** Write the expected behaviour (inputs, outputs, edge cases) from vendor documentation, RFCs, sample logs you generated yourself, or ATT&CK. Record the sources in the PR description.
2. **Do not open the GPLv2 source while implementing.** Reading Wazuh documentation pages to understand *what* a feature does is acceptable; reading its rule XML or C source to see *how* is not.
3. **Test with your own fixtures.** Golden-corpus rows and unit-test samples must be synthetic or produced in your own lab, never copied from the Wazuh ruleset tests.
4. **Declare it.** Tick the clean-room item in the PR template checklist and list your public sources in the PR description.

## 3. Sigma rules and the Detection Rule License (DRL) 1.1

Rules in `rules/` are written for this project. A rule adapted from the SigmaHQ repository is allowed under DRL 1.1, which requires attribution:

- keep the original `author:` line (add yours after it) and a `references:` link to the source rule;
- add `license: DRL-1.1` to the rule;
- keep the DRL 1.1 section in [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

The gate treats a rule that mentions SigmaHQ (or declares `license: DRL`) as derived and fails it when the author or license line is missing.

## 4. Running the gate locally

```bash
python scripts/license-hygiene.py --self-test
python scripts/license-hygiene.py
```

A false positive (for example, a legal document quoting a banned header) is fixed by rewording, or, for files that must quote the markers, by adding the path to `EXEMPT` in the script with a reviewer's approval.
