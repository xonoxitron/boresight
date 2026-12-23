# Disclaimer and Responsibility Discharge

**Read this before using Boresight against any target, program, or production environment.**

**Boresight** is a 100% local offensive-security intelligence engine, radial vulnerability
atlas, and corpus retrieval toolkit built on **ASMIE v0.4.0**. It is distributed exclusively
for **lawful, authorized security testing, bug-bounty research, defensive engineering, and
educational analysis**.

## 1. No Warranty

THE SOFTWARE, DATABASE SCHEMAS, INGESTION SCRIPTS, LOCAL MODEL INTEGRATIONS, EXAMPLES,
DOCUMENTATION, AND GENERATED OUTPUTS ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE, TITLE, AND NON-INFRINGEMENT. THE AUTHORS DO NOT WARRANT THAT THE
SOFTWARE IS ERROR-FREE, THAT ANY CORPUS RECORD, SUBDOMAIN LISTING, CVE MATCH, PAYLOAD, OR
LOCAL LLM OUTPUT IS COMPLETE, ACCURATE, CURRENT, OR SAFE TO EXECUTE.

## 2. Scope, Authorization & Assumption of Risk

You use Boresight **entirely at your own risk**. You are solely responsible for:

- obtaining **explicit written authorization** (or operating strictly within a published bug-bounty
  program's active rules of engagement and safe-harbor policy) before testing any host,
  endpoint, or asset;
- verifying that any discovered subdomain (Chaos attack-surface feed), CVE version match, or
  Nuclei check is **explicitly in scope** — corpus presence is **never** a statement of
  authorization or proof of exploitability;
- treating all third-party vulnerability write-ups, payloads, Proof-of-Concept snippets, and
  Nuclei templates as **untrusted data** (never execute snippets directly on production hosts);
- independently verifying every finding, CVSS vector, and remediation recommendation before
  reporting or applying changes;
- complying with all applicable laws, regulations, disclosure policies, and contractual
  obligations;
- any impact on systems, availability, confidentiality, third parties, or reputation.

## 3. Misuse

**Any use against a system, network, or organization without explicit authorization is misuse
and is not endorsed, supported, or authorized by the authors.** This includes, without
limitation: unauthorized access, automated exploitation of unapproved targets, denial of
service, credential abuse, data exfiltration, or targeting critical infrastructure.

The authors disclaim all responsibility for misuse, and you agree that you alone bear the
consequences of your actions.

## 4. Limitation of Liability and Indemnity

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE AUTHORS, CONTRIBUTORS, AND MAINTAINERS
SHALL NOT BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, CONSEQUENTIAL,
OR PUNITIVE DAMAGES, OR FOR ANY LOSS OF PROFITS, DATA, USE, GOODWILL, OR OTHER INTANGIBLE
LOSSES, ARISING FROM OR RELATED TO THE USE OF OR INABILITY TO USE THIS PROJECT, WHETHER BASED
IN CONTRACT, TORT, NEGLIGENCE, STRICT LIABILITY, OR OTHERWISE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGES.

You agree to **indemnify and hold harmless** the authors, contributors, and maintainers from
any claim, demand, loss, liability, damage, cost, or expense (including reasonable legal fees)
arising out of your use or misuse of the project.

## 5. Third-Party Corpora, Models & Attribution

Boresight ingests and indexes publicly disclosed security research and open-source feeds on
explicit operator invocation (`scripts/boresight_ingest.py`), including publicly disclosed
HackerOne reports (`reddelexc/hackerone-reports` and public disclosure JSONs),
**PayloadsAllTheThings**, **ProjectDiscovery Nuclei Templates & Chaos**, **CISA KEV**,
**FIRST EPSS**, **Exploit-DB**, **HackTricks**, **OWASP Cheat Sheet Series**, **OWASP WSTG**,
**MITRE ATT&CK / CWE / CAPEC**, **GTFOBins**, **SigmaHQ**, and **LOLBAS**, as well as
third-party open-weight models (`Qwen2.5-Coder-3B-Instruct`, `all-MiniLM-L6-v2`,
`bge-small-en-v1.5`).

All third-party corpora, trademarks, program logos, and model weights belong to their
respective owners and carry their own licenses. Inclusion of ingestion adapters implies
**no affiliation, sponsorship, or endorsement**.

## 6. Not Legal Advice

Nothing in this repository constitutes legal advice. Consult qualified legal counsel when your
engagement, jurisdiction, or coordinated disclosure obligations require it.

## 7. Severability

If any provision of this disclaimer is held unenforceable, the remaining provisions remain in
full force and effect.

---

By using Boresight you acknowledge that you have read, understood, and accepted this
disclaimer in full.
