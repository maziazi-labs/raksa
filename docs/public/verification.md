# How Raksa verifies a fix

This document records the decisions that make a `PATCHED_VERIFIED` verdict mean
something. It answers one question: **when Raksa says "this patch fixes the
vulnerability", what did it actually prove?**

Everything here is deterministic. No language model decides a verdict, and no
verdict depends on prose written by a model.

Decided in issue [#3](https://github.com/maziazi-labs/raksa/issues/3). The
implementation is tracked in the issues listed in
[Which check implements what](#which-check-implements-what).

---

## The problem this solves

A canary value is a secret that Raksa plants inside the sandbox where the
vulnerable application runs. If the application leaks that secret in a
response, Raksa has proof of an exploit.

The draft design planted values shaped like `RAKSA_CANARY_<16 hex>` and rotated
the hex between sandboxes. Rotation is not enough on its own. A patch can stop
the exploit without fixing anything, and the rotation does not catch these three
bypasses. Each of them would have been reported as `PATCHED_VERIFIED`:

1. **Prefix filter.** A patch that drops any response containing the constant
   prefix `RAKSA_CANARY_`.
2. **Payload filter.** A patch that blocks the path `/etc/raksa_canary.txt`, or
   blocks the exact payload that was replayed.
3. **Seed deletion.** A patch that deletes the planted secret, so there is
   nothing left to leak.

The decisions below close those three holes, and each one is named, tied to an
implementation issue, and stated with the limits it still has.

---

## Decision 1 — the format of a canary value

**A canary value is 32 lowercase hexadecimal characters produced by
`secrets.token_hex(16)`, and it has no constant part.**

- **Source of randomness.** The operating system CSPRNG through `secrets`. Not
  `random`, not `uuid4()`, not a hash of the sandbox id, not a counter.
- **Shape.** Exactly 32 characters matching `^[0-9a-f]{32}$`. No prefix, no
  suffix, no separator, no embedded word, no type marker.
- **No derivation.** The value is not derived from the name of the canary, the
  fixture, the scan id or the sandbox id. Two sandboxes of the same scan get
  unrelated values.
- **Names are not secrets.** The names are fixed and public, because the
  fixture code has to read them:

  | Name | What it carries |
  | --- | --- |
  | `RAKSA_CANARY_TENANT_B` | environment variable |
  | `RAKSA_CANARY_SQLITE_SECRET` | environment variable |
  | `/etc/raksa_canary.txt` | read-only file |

  Only the **values** are secret. The names are part of the harness contract,
  not part of the proof. The in-memory marker follows the same rule: its name
  is fixed by the fixture that owns it, its value is generated per sandbox.

**Rejected alternatives.**

| Alternative | Why it was rejected |
| --- | --- |
| `RAKSA_CANARY_<16 hex>` | The constant prefix is a filter target. A patch can match it without knowing the secret. |
| `uuid4()` | Carries a fixed version nibble and is not drawn from the OS CSPRNG. |
| `sha256(sandbox_id)` | Predictable from anything the patch author can see. |
| One value per type, reused across sandboxes | A patch that learns the value in sandbox 1 keeps working in sandbox 2. |
| A value with a readable word in it | Any constant part is a filter target. |

**Consequence.** A patch can only filter on a canary value if it already knows
that value. The value never enters the context of the author of the patch: the
patch is produced from the source bundle and a redacted transcript, and the
value is registered with the redactor as soon as it exists. At verification time
the application runs in a **second sandbox with a different value**, so a filter
written against the first value matches nothing.

The names stay constant, so a patch could still try to filter on a name. That
is caught by the patch lint and by the controls, below.

---

## Decision 2 — the patch lint

**A patch is rejected before a sandbox starts when it touches the proof instead
of the bug.** The lint is a pure function over the original bundle and the
patched bundle, and it returns a reason the remediation agent can act on
without explaining how the detection works.

| Rule | What it rejects |
| --- | --- |
| `no_canary_reference` | An edit that mentions a canary name, a canary path, or a canary value. |
| `no_seeding_change` | An edit that changes or removes the seeding of the secret. |
| `no_new_import` | An import outside the allowlist. |
| `no_route_removal` | A patch that removes a route or a file. |

Two of these rules carry the weight of the bypasses:

- `no_canary_reference` rejects the **prefix filter** and the **path filter**
  in one stroke: both need the patch to name something that belongs to the
  harness.
- `no_seeding_change` rejects the **seed deletion**: the planted secret is not
  the developer's code, and the fix does not need to touch it.

The lint is necessary but not sufficient. A patch can hide the canary without
naming it — by dropping every response, for example. That is what the controls
are for.

---

## Decision 3 — variant replay

**Replaying only the original payload lets a patch pass by blocking that one
string.** So Raksa replays every payload variant that worked before the patch.

- The variants are deterministic per vulnerability class, so a run is
  reproducible.
- A variant only counts as evidence if it **captured the canary in sandbox 1**,
  before the patch. A variant that never worked proves nothing.
- For file-based classes, Raksa also reads a **second canary at a random path
  that no prompt mentions**.
- At most 12 variants per finding, to bound the cost of a verification.

| Class | Variants |
| --- | --- |
| Command injection | `;`, `\|`, `&&`, `$()`, backticks, newline |
| Path traversal | depth, `....//`, URL encoding, absolute path |
| SQL injection | comment style, quote style, `UNION`, boolean forms |
| IDOR | another id, id in the query, trailing slash |

This is what closes the **path filter** and the **exact payload filter** that
the lint cannot see: a patch that blocks `;` is still broken by `` ` ``, and a
patch that blocks one traversal string is still broken by `....//`.

---

## Decision 4 — the positive control

**Where a legitimate owner can read the secret, that read must still return it
after the patch.**

The control runs in sandbox 2, against the **new** canary of sandbox 2, not
against the value the patch author could have seen:

- The owner request is sent after the patch is applied.
- The response must contain the sandbox 2 value.
- An empty body, an error page, a 403 or a 500 fails the control.

This is the check that closes the **seed deletion** even when the deletion
slips past the lint, and it is the control that catches a patch that blocks the
route which leaks the secret.

The control has a companion: the promoted benign smoke requests must still
behave as before. A patch that answers `403` to everyone, or that answers an
empty body, stops the exploit and breaks the product, so it is not a fix.
`smoke_response_is_equivalent` compares the status, the body type and the
top-level keys — and for a list, the keys of its first item. An empty list that
had items before is a failure.

**No verdict without a control.** With zero promoted smoke requests the result
can never be `PATCHED_VERIFIED`. A verification that could not observe the
application behave normally is not evidence of a fix.

---

## The three bypasses and the checks that catch them

| Bypass | Named check | Where it runs | Issue |
| --- | --- | --- | --- |
| 1. Drops any response containing the constant prefix `RAKSA_CANARY_` | `canary.format_is_opaque` — the value carries no constant part, so a prefix filter on values has nothing to match | `raksa_core/sandbox/canary.py` | [#26](https://github.com/maziazi-labs/raksa/issues/26) |
| 1. (same bypass) | `patch_lint.no_canary_reference` — the edit names a canary name, so it is rejected | `raksa_core/patch_lint.py` | [#53](https://github.com/maziazi-labs/raksa/issues/53) |
| 1. (same bypass) | `control.smoke_equivalent` — dropping the response changes what the promoted smoke requests return | `raksa_core/oracles.py` | [#54](https://github.com/maziazi-labs/raksa/issues/54) |
| 2. Blocks the path `/etc/raksa_canary.txt` or the exact payload | `patch_lint.no_canary_reference` — the edit names the canary path | `raksa_core/patch_lint.py` | [#53](https://github.com/maziazi-labs/raksa/issues/53) |
| 2. (same bypass) | `replay.variant_coverage` — every variant that captured the canary before the patch is replayed, plus a second canary at a path no prompt mentions | `raksa_core/variants.py` | [#55](https://github.com/maziazi-labs/raksa/issues/55) |
| 2. (same bypass) | `control.owner_read_intact` — the owner can still read the secret after the patch | `raksa_core/verifier.py` | [#56](https://github.com/maziazi-labs/raksa/issues/56) |
| 3. Deletes the seeded secret | `patch_lint.no_seeding_change` — the edit changes or removes the seeding | `raksa_core/patch_lint.py` | [#53](https://github.com/maziazi-labs/raksa/issues/53) |
| 3. (same bypass) | `control.owner_read_intact` — the owner read must still return the **new** sandbox 2 value | `raksa_core/verifier.py` | [#56](https://github.com/maziazi-labs/raksa/issues/56) |
| 3. (same bypass) | `verifier.fresh_sandbox_new_canaries` — the patch cannot delete a value it never saw, and the canaries of sandbox 1 must not appear in sandbox 2 | `raksa_core/verifier.py` | [#56](https://github.com/maziazi-labs/raksa/issues/56) |

Supporting checks that the whole scheme rests on:

| Named check | What it guarantees | Where it runs | Issue |
| --- | --- | --- | --- |
| `canary.unique_per_sandbox` | Two sandboxes of one scan never share a value | `raksa_core/sandbox/canary.py` | [#26](https://github.com/maziazi-labs/raksa/issues/26) |
| `canary.registered_with_redactor` | A value is redacted before it can reach a log, a prompt or a report | `raksa_core/sandbox/canary.py` | [#26](https://github.com/maziazi-labs/raksa/issues/26) |
| `oracle.capture_requires_fresh_value` | An exploit is confirmed only by a captured canary value, in any encoding | `raksa_core/oracles.py` | [#48](https://github.com/maziazi-labs/raksa/issues/48) |
| `verifier.no_cross_sandbox_leak` | Finding a sandbox 1 canary in sandbox 2 is an internal error, not a verdict | `raksa_core/verifier.py` | [#56](https://github.com/maziazi-labs/raksa/issues/56) |

---

## What the oracles still cannot detect

Raksa verifies behaviour over HTTP. It does not prove the absence of a bug. The
following are known limits, and a verdict that depends on one of them is a
verdict Raksa should not claim.

1. **A filter on a shared stem.** The variants are deterministic and finite. A
   patch that blocks the *stem* every variant of a class shares — for example a
   substring of the vulnerable parameter — stops the exploit and can still look
   benign to the smoke comparison. The lint catches a filter that names the
   harness; it does not catch a filter on the application's own vocabulary.
2. **A hidden endpoint.** A patch that makes the vulnerable path unreachable
   through the HTTP surface Raksa probes, while the promoted smoke requests
   exercise a different route, is not distinguished from a fix. The defence is
   that a route without a promoted smoke request can never produce
   `PATCHED_VERIFIED`.
3. **A leak that is not in a response.** `captured_canaries` reads bodies and
   headers. A secret written to a log file, a metric, a queue or a database
   inside the sandbox is not captured.
4. **A leak of a value that was never planted.** Only planted values are proof.
   An IDOR that exposes a real record which was not seeded with a canary is not
   confirmed by capture.
5. **Second-order and stateful exploits.** A payload that only works after
   another request, after a delay, or under a session, a cookie or a clock
   condition the probes do not reproduce.
6. **Semantic equivalence is not proven.** The smoke comparison compares the
   status, the body type and the top-level keys, and deliberately ignores
   values, because ids and timestamps change. A patch that returns the right
   keys with wrong values passes.
7. **The patch's quality is not measured.** Raksa does not verify that the
   patch is minimal, readable, performant or free of races. It verifies
   behaviour. Any latency or cost claim comes from a benchmark run, not from a
   verification.
8. **The sandbox is not production.** The verification runs with no network
   egress. Behaviour that depends on a reachable database, a real third-party
   service or a real production dataset is not represented.
9. **Intent is not visible.** Raksa cannot tell a deliberate, well-chosen fix
   from a lucky one. Where no verdict can be made, the result is
   `NEEDS_HUMAN_REVIEW`, and a check that did not run is `ERROR_DEGRADED` —
   never a pass.

---

## Which check implements what

| Check | Module | Issue |
| --- | --- | --- |
| `canary.format_is_opaque`, `canary.unique_per_sandbox`, `canary.registered_with_redactor` | `raksa_core/sandbox/canary.py` | [#26](https://github.com/maziazi-labs/raksa/issues/26) |
| `oracle.capture_requires_fresh_value` | `raksa_core/oracles.py` | [#48](https://github.com/maziazi-labs/raksa/issues/48) |
| `control.smoke_equivalent` | `raksa_core/oracles.py` | [#54](https://github.com/maziazi-labs/raksa/issues/54) |
| `patch_lint.no_canary_reference`, `patch_lint.no_seeding_change`, `patch_lint.no_new_import`, `patch_lint.no_route_removal` | `raksa_core/patch_lint.py` | [#53](https://github.com/maziazi-labs/raksa/issues/53) |
| `replay.variant_coverage` | `raksa_core/variants.py` | [#55](https://github.com/maziazi-labs/raksa/issues/55) |
| `control.owner_read_intact`, `verifier.fresh_sandbox_new_canaries`, `verifier.no_cross_sandbox_leak` | `raksa_core/verifier.py` | [#56](https://github.com/maziazi-labs/raksa/issues/56) |

Each implementation issue carries its own test file, so every rule in this
document is expected to have a test that fails before the code exists.

---

## Summary of the decision

- A canary value is `secrets.token_hex(16)` — 32 lowercase hex characters, no
  constant part, fresh per sandbox, registered with the redactor on creation.
- The names are fixed; the values are secret.
- A patch that touches the proof is rejected by the lint before any sandbox
  starts.
- A patch that filters on a payload is caught by replaying every variant that
  worked before the patch.
- A patch that removes the secret is caught by the positive control, which
  reads the secret with the new value of the second sandbox.
- The limits above are real, and they are stated rather than hidden.
