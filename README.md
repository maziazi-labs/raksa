---
description: A security check for apps built with Python and FastAPI.
---

# What is Raksa?

Raksa finds out whether your app gives away data it should protect. It attacks a copy of the app, shows you what leaked, and tests a fix.

*Raksa* means guard.

## Why it exists

Small teams now build apps with AI tools, often without a security expert. The code is written faster than anyone can check it.

Many apps check that you are signed in, but forget to check that the record is yours. Change one number in the web address and you can read a stranger's invoice.

## Why it is urgent

| When | What was measured |
| --- | --- |
| Code is written | AI-generated code added a known security flaw in 45% of the test tasks. Newer, larger models did no better. |
| Packages are added | At least 5.2% of the packages suggested by commercial AI models did not exist. For open-source models it was 21.7%. |
| The app goes live | One scan of 1,645 apps built with Lovable found 170 with weak rules on who can read the data. |
| The flaw is fixed | Fixing half of the flaws in the three top groups takes six to seven months, even in careful teams. |
| The leak is paid for | The average data breach cost $4.99 million in 2026, a record high. |

Lovable disputes the public record of its case, CVE-2025-48757. It says each customer is responsible for protecting their own app.

* [Veracode, 2025: AI-generated code](https://www.veracode.com/resources/analyst-reports/2025-genai-code-security-report/)
* [USENIX Security, 2025: packages that do not exist](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)
* [Matt Palmer, 2025: the scan of 1,645 apps](https://mattpalmer.io/posts/statement-on-CVE-2025-48757/)
* [Veracode, 2026: time to fix, from the Verizon report](https://www.veracode.com/blog/2026-verizon-dbir-application-security/)
* [IBM, 2026: the cost of a data breach](https://www.ibm.com/reports/data-breach)

## The goal

Catch the leak before release, and prove that the fix works.

* **Prove it.** A leak counts only when a planted secret comes out.
* **Fix it.** The same attack must fail, and the app must still work.
* **Make it easy.** Plain words, for teams without a security expert.

## What Raksa does

1. It hides a fake secret in a copy of your app.
2. It attacks that copy. If the secret comes back, the leak is proven.
3. It writes a fix and repeats the attack on a second copy, with a new secret.

An AI model suggests the attacks and the fixes. Ordinary code decides the result, so a confident answer from the AI is never enough.

{% hint style="warning" %}
A pass means this run found no leak. It does not prove that your app is secure.
{% endhint %}

## Choose where to start

* [See it work in your browser, no account needed](start/try-the-demo.md)
* [Check your own code in one command](start/first-check.md)
* [Let your coding agent use it](guides/mcp.md)
* [Check every pull request on GitHub](guides/github-action.md)


Live-edit proof: written on 31 December 2026 at 15:20 UTC from an edit on the `gitbook` branch.
