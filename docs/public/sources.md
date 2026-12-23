# Sources

Every number that the README, the demo video or the hackathon submission shows
comes from this file or from `benchmark.md`. A number that is in neither file is
not published.

The rule for this file: one row per claim, one primary source per row, the
publisher's own wording quoted, and the date on which that source was opened.
A claim without a primary source that was opened on the recorded date was
dropped, not softened. Measurements of Raksa itself belong in `benchmark.md`;
they are not here.

Checked on: **2026-12-23**. Every source in this file was opened on that date
unless its row says otherwise.

---

## 1. Numbers we may publish

### 1.1 AI-generated code fails security checks

| Claim to publish | Primary source | Exact wording | Checked |
| --- | --- | --- | --- |
| In Veracode's 2025 GenAI Code Security Report, AI-generated code introduced a risky security flaw in 45% of the tested tasks. | Veracode, *2025 GenAI Code Security Report*, landing page <https://www.veracode.com/resources/analyst-reports/2025-genai-code-security-report/> | "AI-generated code introduced risky security flaws in 45% of tests." | 2026-12-23 |
| The same figure in the report PDF, with the OWASP wording. | Report PDF p. 4 and p. 15, <https://www.veracode.com/wp-content/uploads/2025_GenAI_Code_Security_Report_Final.pdf> | "in 45% of the tasks the model introduces a known security flaw into the code" / "in 45% of the cases these models introduce a detectable OWASP Top 10 security vulnerability into the code" | 2026-12-23 |
| The rate has not improved as models got better. | Same landing page | "Larger, newer AI models didn't improve security." | 2026-12-23 |
| The most recent edition, for comparison: roughly 44% of tasks in 2026. | Veracode, announcement of the *2026 GenAI Code Security Report*, <https://www.veracode.com/blog/2026-genai-code-security-report-ai-risk/> | "roughly 44% of AI code generation tasks introduced a risky security vulnerability in tests" | 2026-12-23 |
| The March 2026 update exists and says the same. | Veracode, *Spring 2026 GenAI Code Security Update*, <https://www.veracode.com/blog/spring-2026-genai-code-security/> | "security pass rates remain stubbornly stuck at approximately 55%" | 2026-12-23 |

Publish the 45% figure as **45% of tests (tasks)**, not as "45% of code
samples". Veracode counts generation tasks, not samples.

### 1.2 Package hallucination (slopsquatting)

| Claim to publish | Primary source | Exact wording | Checked |
| --- | --- | --- | --- |
| 576,000 code samples, 16 models, two languages. | Spracklen et al., *We Have a Package for You!*, USENIX Security 25, <https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen> and <https://arxiv.org/abs/2406.10279> | "we generate 576,000 code samples in two programming languages that we analyze for package hallucinations" | 2026-12-23 |
| The share of hallucinated packages, split by model type. | Same paper, abstract | "the average percentage of hallucinated packages is at least 5.2% for commercial models and 21.7% for open-source models" | 2026-12-23 |
| The number of unique hallucinated package names. | Same paper, abstract | "205,474 unique examples of hallucinated package names" | 2026-12-23 |
| The overall package-level share. | Same paper, PDF | "2.23 million packages … of which 440,445 (19.7%) were determined to be hallucinations" | 2026-12-23 |

Publishable form:

> In a USENIX Security 2025 study of 576,000 code samples from 16 code-generating
> models, at least 5.2% of the packages recommended by commercial models and 21.7%
> by open-source models did not exist, with 205,474 unique hallucinated package names.

The paper is the source. Cloud Security Alliance restated it in April 2026
research notes, but those notes mix the two denominators, so they are not cited
here. See section 3.1.

### 1.3 Access control in AI-built apps

| Claim to publish | Primary source | Exact wording | Checked |
| --- | --- | --- | --- |
| The CVE exists, is critical, and is disputed by the vendor. | NVD record for CVE-2025-48757, <https://nvd.nist.gov/vuln/detail/CVE-2025-48757>, JSON at <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-48757> | "An insufficient database Row-Level Security policy in Lovable through 2025-04-15 allows remote unauthenticated attackers to read or write to arbitrary database tables of generated sites." | 2026-12-23 |
| The dispute is recorded in the CVE itself. | Same record, description and `cveTags` (`disputed`, `exclusively-hosted-service`) | "NOTE: this is disputed by the Supplier because each individual customer of the Lovable platform accepts a responsibility over protecting the data of their application." | 2026-12-23 |
| The score, the weakness and the dates. | Same record | CVSS 3.1 base score **9.3 CRITICAL**, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`, CWE-863, published **2025-05-30**, last modified **2026-06-17**. NVD's own status is `Deferred`, so the 9.3 is the CNA's score carried by NVD, not an NVD assessment. | 2026-12-23 |
| How many projects the researcher's own scan found with the flaw. | Matt Palmer's disclosure statement, 2025-05-29, <https://mattpalmer.io/posts/statement-on-CVE-2025-48757/> | "The scan, completed on March 21st, identified 303 endpoints across 170 projects (approximately 10.3% of the 1645 analyzed) with inadequate RLS settings." | 2026-12-23 |
| The CVE write-up itself. | <https://mattpalmer.io/posts/CVE-2025-48757/> and the submitted text <https://gist.github.com/lhchavez/625ee42a6c408a850d35e50f8e649de9> | "This affects any Lovable project that uses a database, created on or before April 15th, 2025, but may also affect projects created after that date." / "Patches and Updates … None available" | 2026-12-23 |

Publishable form:

> CVE-2025-48757 (CVSS 9.3, CRITICAL) is an insufficient row-level-security policy in
> Lovable that let unauthenticated attackers read or write arbitrary tables of
> generated sites. The vendor disputed the record. The researcher's own scan of
> 1,645 Lovable projects found 303 exposed endpoints across 170 projects.

### 1.4 What a breach costs

| Claim to publish | Primary source | Exact wording | Checked |
| --- | --- | --- | --- |
| Global average cost of a data breach, 2026. | IBM, *Cost of a Data Breach Report 2026*, <https://www.ibm.com/reports/data-breach> | "4.99M The global average cost of a data breach, in USD, a 12% increase over last year and a record high" | 2026-12-23 |
| United States average cost of a data breach, 2026. | Same report, PDF p. 6 (printed p. 11), <https://www.ibm.com/downloads/documents/us-en/16dd90a741c46c2c> | "Average breach costs in the US reached a record USD 11.5 million, an 11% increase over last year and nearly double the global average." | 2026-12-23 |
| The report date and its method. | IBM press release, 2026-07-29, <https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled,-costing-companies-6-million-on-average> | "based on breaches experienced by 602 organizations globally between March 2025 and February 2026" | 2026-12-23 |
| The previous edition, for comparison. | IBM press release, 2025-07-30, <https://newsroom.ibm.com/2025-07-30-ibm-report-13-of-organizations-reported-breaches-of-ai-models-or-applications,-97-of-which-reported-lacking-proper-ai-access-controls> | "the average U.S. cost of a breach reached a record $10.22 million" | 2026-12-23 |

Publish **$4.99M global** and **$11.5M in the United States**, and attribute both
to the *Cost of a Data Breach Report 2026*, not to a blog that summarises it.

### 1.5 How slow remediation is

| Claim to publish | Primary source | Exact wording | Checked |
| --- | --- | --- | --- |
| Six to seven months to reach 50% remediation in the top three CWE categories. | Veracode, *What the 2026 Verizon DBIR Reveals About the State of Application Security*, 2026-05-19, <https://www.veracode.com/blog/2026-verizon-dbir-application-security/> | "Across the top three CWE categories, the median time to reach 50% remediation is between six and seven months." | 2026-12-23 |
| The worst category in the same dataset. | Same post | "Improper Input Validation, at just over 13 months to reach 50% resolution." | 2026-12-23 |
| Veracode's own remediation median, if we want a vendor number instead. | *2025 State of Software Security*, PDF p. 25, <https://www.veracode.com/wp-content/uploads/2025/02/State-of-Software-Security-2025.pdf> | "The typical organization takes about five months to fix half of all detected security flaws (that's the median)." | 2026-12-23 |
| The 2026 edition's half-life. | *2026 State of Software Security*, PDF p. 14, <https://www.veracode.com/wp-content/uploads/2026-State-of-Software-Security-Report.pdf> | "Fix Speed (Half-Life) Across All Scan Types: 243 days" | 2026-12-23 |

The six-to-seven-month figure is Veracode's summary of a CWE survival analysis
in the Verizon 2026 DBIR. The DBIR PDF is registration-gated (HTTP 401), so the
wording we can quote is Veracode's, and the attribution must be "Veracode,
quoting the 2026 Verizon DBIR". The two Veracode figures (about five months in
2025, 243 days in 2026) do not agree with each other; pick one and name it.

---

## 2. What the other tools cost

Only prices published on a vendor's own page are listed. Where a vendor
publishes no price, the row says so instead of estimating.

| Vendor | Published price | Billing unit | Source | Checked |
| --- | --- | --- | --- | --- |
| GitHub Advanced Security (Code Security) | "$30USD", "per active committer/month" | per active committer per month | <https://github.com/security/plans> | 2026-12-23 |
| GitHub Advanced Security (Secret Protection) | "$19USD", "per active committer/month" | per active committer per month | <https://github.com/security/plans> | 2026-12-23 |
| GitHub code scanning on public repositories | free | — | <https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security> | 2026-12-23 |
| Aikido | monthly "$350 / month", "$700 / month", "$1,050 / month", free tier "$0"; annual toggle ("10% off"): Basic $3,780, Pro $7,560, Advanced $11,340 per year for 10 users, up to $56,700 per year for Advanced with 50 users | total platform fee (monthly includes 10 users), not per committer; annual price scales with the number of users | <https://www.aikido.dev/pricing> | 2026-12-23 |
| Semgrep | "Starting at $30 / month per contributor"; free edition "No charge for up to 10 contributors" | per contributor per month | <https://semgrep.dev/pricing> | 2026-12-23 |
| Snyk | "$0 / month" free; "Starting at $25 / month" for teams of up to 10 developers | per month per team | <https://snyk.io/pricing> | 2026-12-23 |
| SonarQube Cloud | "SonarQube plan pricing starts at $34 monthly for analysis of up to 100k LOC" | maximum private lines of code, not per user | <https://www.sonarsource.com/pricing/> | 2026-12-23 |
| Checkmarx | no price published: "Checkmarx One is priced per package and tailored to your environment, so there's no one-size-fits-all list price." | — | <https://www.checkmarx.com/pricing/> | 2026-12-23 |
| Veracode | no price published on its pricing page | — | <https://www.veracode.com/pricing/> | 2026-12-23 |
| Bearer | no price published; the pricing URL redirects to the homepage. The CLI is free and source-available under the Elastic License 2.0. | — | <https://www.bearer.com/>, <https://github.com/bearer/bearer> | 2026-12-23 |

Rules that follow from these rows:

- Do not publish a blanket "$30–$49 per committer per month" range for
  enterprise AppSec suites. Only GitHub publishes a per-committer price
  today, and it is $30 for Code Security. Veracode and Checkmarx publish no
  price at all.
- Do not publish a "$30K–$500K per year" range. The only annual prices in
  the table are Aikido's: $3,780 (Basic, 10 users) to $56,700 (Advanced,
  50 users) per year.
- Do not mix units. GitHub prices per active committer, Aikido per platform
  fee including ten users, SonarQube per lines of code, Semgrep per
  contributor, Snyk per team.

---

## 3. Claims from the draft that were wrong

### 3.1 The slopsquatting claim

| | |
| --- | --- |
| Claim in the draft | "A Cloud Security Alliance research note (April 2026) analyzing 576,000 AI code samples found 19.7% referenced at least one non-existent package name." |
| Verdict | Attribution and denominators wrong. The numbers come from Spracklen et al., and the 19.7% is a share of packages, not of samples. |
| Primary source | Spracklen et al., *We Have a Package for You!*, USENIX Security 25, <https://arxiv.org/abs/2406.10279> and <https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen> |
| Exact wording | "we generate 576,000 code samples in two programming languages that we analyze for package hallucinations" and "the average percentage of hallucinated packages is at least 5.2% for commercial models and 21.7% for open-source models, including a staggering 205,474 unique examples of hallucinated package names" |
| What the paper says about 19.7% | In the paper PDF, 19.7% is the share of the 2.23 million *generated packages* that were hallucinations (440,445 of them), including 205,474 unique non-existent names. It is not the share of code samples. |
| What Cloud Security Alliance published | Two April 2026 CSA research notes repeat 19.7%: <https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-codegen-vulnerability-debt-20260406-csa/> (2026-04-06, pairs 576,000 samples with "19.7% of AI-suggested package dependencies were hallucinated", and cites press coverage for the figure) and <https://labs.cloudsecurityalliance.org/research/csa-research-note-slopsquatting-ai-supply-chain-20260419-csa/> (2026-04-19, "2.23 million code samples … 440,445 — 19.7% — contained at least one hallucinated package name"). Both notes mis-state the paper's denominators. |
| Decision | Cite the paper. Do not cite CSA for the 19.7% figure, and do not publish "19.7% of samples". Publish the split from the abstract: at least 5.2% (commercial) and 21.7% (open-source) of packages hallucinated, out of 576,000 code samples. |

### 3.2 The CVE claim

| | |
| --- | --- |
| Claim in the draft | "CVE-2025-48757 (missing tenant isolation / Row-Level Security across 170+ AI-built apps)" |
| Verdict | The CVE is real and critical, but the CVE is disputed by the vendor and "170+ AI-built apps" is not what any primary source says. |
| Primary source | NVD record <https://nvd.nist.gov/vuln/detail/CVE-2025-48757>; researcher's statement <https://mattpalmer.io/posts/statement-on-CVE-2025-48757/> |
| Exact wording | "identified 303 endpoints across 170 projects (approximately 10.3% of the 1645 analyzed) with inadequate RLS settings" |
| Decision | Keep the CVE, with the dispute stated. Replace "170+ AI-built apps" with the researcher's own numbers: 303 endpoints across 170 of 1,645 scanned projects. Drop "170+" — that wording appears only in press coverage, and no primary source states a count of affected applications. Also drop any implication that the flaw is fixed: the write-up lists "Patches and Updates … None available" and the vendor's changelog at <https://docs.lovable.dev/changelog> never mentions the CVE (opened 2026-12-23). |

### 3.3 The remediation-speed claim

| | |
| --- | --- |
| Claim in the draft | "Veracode (2026, citing Verizon DBIR data) reports a 6–7 month median time to reach 50% remediation on top CWEs" |
| Verdict | The number is right, the citation is thin. |
| Primary source | Veracode blog, 2026-05-19, <https://www.veracode.com/blog/2026-verizon-dbir-application-security/> |
| Exact wording | "Across the top three CWE categories, the median time to reach 50% remediation is between six and seven months." |
| Decision | Publish it as "Veracode, summarising a CWE survival analysis from the 2026 Verizon DBIR". The DBIR PDF itself is registration-gated, so the wording we can quote is Veracode's. If a second number is wanted, use Veracode's own report: "about five months to fix half of all detected security flaws (that's the median)" (2025 State of Software Security, p. 25), and say which report it comes from. |

### 3.4 The breach-cost claim

| | |
| --- | --- |
| Claim in the draft | "IBM's Cost of a Data Breach Report 2026 places the global average breach cost at $4.99M ($11.5M in the US)", linked to a third-party blog. |
| Verdict | The numbers are right, the link is wrong. |
| Primary source | <https://www.ibm.com/reports/data-breach> and the report PDF <https://www.ibm.com/downloads/documents/us-en/16dd90a741c46c2c> |
| Decision | Link IBM's own page and PDF. Do not link a blog that summarises the report. |

### 3.5 The pricing claim

| | |
| --- | --- |
| Claim in the draft | "Enterprise AppSec suites (Veracode, Checkmarx, GitHub Advanced Security, Aikido) cost $30–$49/committer/month to $30K–$500K/year." |
| Verdict | Only one of the four publishes a per-committer price (GitHub, $30). Only Aikido publishes annual prices ($3,780 to $56,700 per year for 10 to 50 users), and it is priced per platform, not per committer. No vendor publishes a $30K–$500K/year range. |
| Primary sources | Section 2 of this file. |
| Decision | Replace with the published prices in section 2, each with its own unit, or drop the pricing comparison. |

---

## 4. Claims that were dropped

| Claim in the draft | Why it was dropped | What we say instead |
| --- | --- | --- |
| "introduce OWASP Top 10 flaws" attached to the 45% figure on the landing page | The landing page sentence carries no OWASP wording. The OWASP wording is in the report PDF, p. 15. | Cite the PDF for the OWASP wording, or leave it out and keep "45% of tests". |
| "a Cloud Security Alliance research note (April 2026)" as the source of the slopsquatting numbers | The CSA notes restate the paper and mis-state its denominators. | Cite Spracklen et al. (USENIX Security 25). |
| "19.7% of 576,000 samples referenced at least one non-existent package" | Mixes the paper's two denominators. | "at least 5.2% for commercial models and 21.7% for open-source models" over 576,000 code samples; 205,474 unique hallucinated names. |
| "170+ AI-built apps" affected by CVE-2025-48757 | No primary source states a count of affected apps; "170" is the researcher's count of vulnerable projects in his own scan. | "303 endpoints across 170 of 1,645 scanned projects", plus the disputed status. |
| "$30K–$500K/year" for enterprise AppSec | No vendor in the table publishes a range like that. The only annual prices published are Aikido's ($3,780 to $56,700 per year, 10 to 50 users). | The published per-committer, per-team and per-platform prices in section 2. |
| "Static SAST tools (Semgrep, SonarQube, CodeQL) lack runtime execution" | Kept only where a primary source supports it. | See section 5: SonarQube Cloud is static analysis; Veracode and Checkmarx both publish DAST, so they cannot be described as static-only. |
| "Charles Jones (2026), layered AI-coding security" as a design reference | <https://charlesjones.dev/blog/semgrep-ai-assisted-development-security-scanning> returns HTTP 403 to automated requests on the check date, so the source could not be opened. | Either a person opens it and records the wording here, or drop the reference. |

---

## 5. The competitor table, checked against public sources

Every cell was checked against the competitor's own documentation or public
repository. A cell that cannot be shown is marked "not shown".

### 5.1 Legacy SAST and code scanning

| Capability claim | What the primary source shows | Verdict |
| --- | --- | --- |
| Semgrep analyses Python in the context of FastAPI | Semgrep docs list FastAPI under supported frameworks for the Python engine: <https://docs.semgrep.dev/languages/python> | Keep, with the caveat that framework-specific Pro rules do not run in the Community Edition: "many framework specific Pro rules will fail to return findings if run on Semgrep CE." |
| Semgrep, SonarQube and CodeQL do not run the application | SonarQube Cloud is documented as static analysis: <https://www.sonarsource.com/products/sonarqube/>. CodeQL is documented as static analysis and secret scanning: <https://github.com/security/advanced-security> ("static analysis, software composition analysis, and secret scanning"). Semgrep's CLI analyses code, not a running service. | Keep for Semgrep, SonarQube and CodeQL. Do not extend it to Veracode and Checkmarx: Checkmarx states "DAST validates exploitability against running applications and APIs" (<https://www.checkmarx.com/products/>) and Veracode states "DAST tests a running application from the outside in" (<https://www.veracode.com/products/application-security/>). |
| These tools propose fixes | Semgrep Autofix "uses AI to generate proposed code changes for Semgrep Code findings and open a draft pull or merge request" (<https://docs.semgrep.dev/semgrep-code/triage-remediation/autofix>). Snyk Agent Fix "provides production-ready code fixes" (<https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/manage-code-vulnerabilities/fix-code-vulnerabilities-automatically>). GitHub Copilot Autofix "generate automatic fixes for 90% of alert types in JavaScript, Typescript, Java, and Python" (<https://github.com/pricing>). | Keep. What none of them shows is a fix that is re-verified by replaying the exploit against the patched code in a fresh environment. |
| None of them detect hallucinated packages | No slopsquatting or non-existent-package claim appears in the Semgrep, Snyk, CodeQL or Bearer documentation. Semgrep documents malicious and typosquatted dependencies (<https://docs.semgrep.dev/semgrep-supply-chain/malicious-dependencies>), which is a different thing. | Keep, and state it as "not documented" rather than "not present". |
| pip-audit only checks dependencies | "pip-audit is not a static code analyzer. It analyzes dependency trees, not code" and it "must not assume that pip-audit will defend you against malicious packages" (<https://github.com/pypa/pip-audit>). Its advisory database covers "advisories for packages published on pypi.org" (<https://github.com/pypa/advisory-database>). | Keep. |

### 5.2 The other hackathon projects

| Project | Public repository | What the repository shows | Verdict on the draft's cells |
| --- | --- | --- | --- |
| Detonate | <https://github.com/mukul975/Malware-Sandbox-mcp> | "Detonate files & URLs in cloud malware sandboxes (Hybrid Analysis, tria.ge, ANY.RUN) and enrich IOCs" across "9 backends … 20 tools". Detonation takes 2–10 minutes and requires third-party cloud sandboxes and the user's own API keys. | "Third-party MCP servers", "detonation only, no patch", "forensic telemetry" and "cloud-centric" are shown. No slopsquatting check, no IDOR simulation and no patch proposal are shown. |
| Gatekeeper Cloud | <https://github.com/HasanAsgap/gatekeeper-cloud> | "Neuro-symbolic pipeline + live LLM reviewer: a PR safety gate". It reads a diff, and its own README lists what it does not claim: "No claim the gate catches arbitrary logic bugs in arbitrary PRs". It retrieves "live security advisories" from OSV.dev for dependencies that appear in the diff. | "PR policy review (no PoC)" is shown. No slopsquatting check, no exploit PoC and no IDOR simulation are shown. OSV.dev lookups are advisory lookups for packages that already exist, not existence checks. |
| SentinelFlow | <https://github.com/ccfdfvapour/sentinelflow-zyrelyx> | "Verifier-gated multi-agent incident triage, patching & sandbox verification". It reproduces an incident, proposes a patch and "independently verifies the result" through "baseline failures become verified candidate passes". SQLite history, "No cloud service, account, API key, or database server is needed". | "Local SQLite" and "Partial" for sandboxed patch verification are shown. The comparison with Raksa must be careful: SentinelFlow verifies a patch by replaying its own tests, and its own README says its auditor "is focused analysis, not a comprehensive SAST scanner". No slopsquatting check and no IDOR simulation are shown. |

Nothing in these three repositories shows a <2s editor check, a
non-existent-package check, a multi-tenant IDOR simulation with a canary
proof, or a patch verified by replaying the exploit in a fresh environment.
Those cells stay, but only as claims about Raksa's own behaviour, which
`benchmark.md` must back.

---

## 6. The research the design leans on

All three arXiv identifiers exist. The draft's one-line credit for each is
corrected below, because two of the three labels describe something the paper
does not do.

| Reference | Exists | What the paper is | What the design may credit it with |
| --- | --- | --- | --- |
| VeriPort, arXiv:2606.22704, "VeriPort: Automated and Verified Patch Backporting at Scale", submitted 2026-06-21 | yes | It backports a security patch to every affected version of a package and "builds a chain of evidence to confirm that the patch blocks exploitation and preserves intended behavior". It "reliably resolves 95.3% of 128 backporting tasks in BackportBench". | Backporting and evidence chains for verified patches. The draft's label "Dual-Oracle patch verification" is Raksa's own term and is not what the paper claims. |
| RECEIPT, arXiv:2607.18575, "RECEIPT: Deterministic, Reward-Hacking-Resistant Verification for White-Box Agentic XSS Discovery", submitted 2026-07-20 | yes | A verifier for agentic XSS findings that uses environment isolation, proof-of-concept restrictions, role separation and verdict binding. It was tested on 95 real-world applications, reported 24 previously unknown vulnerabilities, 12 acknowledged by maintainers, and recovered the labelled CVE in 36% of known-vulnerability targets. | Reward-hacking-resistant, deterministic confirmation of an agent's finding. The scope is XSS in a browser replay, so it is not a general FastAPI template. Its 36% recovery rate is its own number and is not comparable to ours without our own measurement. |
| AXE, arXiv:2602.14345, "AXE: Grey-Box Exploitability Confirmation for Localized Vulnerability Reports", submitted 2026-02-15 (v2 2026-06-20) | yes | A multi-agent exploit engine that uses "a CWE classification and a vulnerable code location" to turn a reported vulnerability into an exploit. It reports a "30% exploitation success rate" on CVE-Bench and "1.75x performance gain" from grey-box metadata in a single-agent setting. | Grey-box exploit confirmation from a vulnerability type and a code location. The draft's label "honest non-verification semantics" is not the paper's contribution. Its 30% success rate means our own rates need our own benchmark, not a comparison with AXE. |
| Ali Pajand, "Moving deterministic checks into the editor with MCP", 2026-02-09, <https://alipajand.com/writing/why-i-automate-code-review-with-mcp> | yes | "Human review should begin where deterministic checking stops." The editor-level MCP checks are fast feedback; CI stays the authoritative merge gate. | The two-flow design: a fast local check while coding, and the authoritative gate before merge. This reference backs the design; it carries no statistic. |
| Charles Jones, "Semgrep, AI-assisted development, security scanning", <https://charlesjones.dev/blog/semgrep-ai-assisted-development-security-scanning> | could not be opened | The site returned HTTP 403 to automated requests on 2026-12-23, including its home page. | Drop the reference, or have a person open it and add the wording here. |

---

## 7. Re-checking this file

- Open every URL again and confirm the quoted wording still exists on the page.
- If a row's source has changed its figure, update the row and its check date.
- A new claim is added only with a primary source that was opened, and only
  with the publisher's wording quoted here.
- A claim whose source disappears is dropped, not kept with an old date.
