# Self-hosting Raksa

This guide covers the parts of a self-hosted deployment that live outside the
Raksa process. The first section builds the E2B sandbox template that runs
scanned targets in the cloud.

## Build the E2B sandbox template

Raksa executes untrusted target code in a sandbox. The cloud sandbox is an E2B
microVM started from a template that already holds the runtime dependencies, so
a scan does not install anything before it boots a target.

Building the template is an owner action: you run it once with your own E2B
account, and Raksa reuses the resulting template.

### What the template contains

| Item | Value |
| --- | --- |
| Base image | `python:3.12-slim-bookworm`, pinned by digest in `raksa_core/sandbox/e2b.Dockerfile` |
| Python | 3.12 |
| Dependencies | The nine distributions of the sandbox allowlist, pinned in `raksa_core/sandbox/requirements.txt` |
| Boot script | `/opt/raksa/_raksa_boot.py` |
| Probe script | `/opt/raksa/_raksa_probe.py` |
| User | `1000:1000` (`raksa`) |
| Secrets | None. Canary values are generated per sandbox and planted at run time. |

The package names in `raksa_core/sandbox/requirements.txt` are exactly
`SANDBOX_MODULES` in `raksa_core/recon/imports.py`. A unit test
(`tests/unit/sandbox/test_e2b_template.py`) compares them, so the scanner and
the images cannot disagree about what the sandbox can import. The Docker
sandbox image (#29) will install the same file, which keeps the two images from
drifting.

The image holds no target code and no canary value: the runner uploads the
target and plants the canary values when it starts a sandbox.

### Prerequisites

- An E2B account and its API key.
- Node.js 22 or later and the E2B CLI:

```bash
npm install --global @e2b/cli
e2b auth login
```

The CLI reads `E2B_API_KEY` when it is set in the environment, so a build on a
machine without a browser login can use the key directly:

```bash
export E2B_API_KEY=...
```

### Build command

Run this from the repository root:

```bash
e2b template create raksa-sandbox \
  --path raksa_core/sandbox \
  --dockerfile e2b.Dockerfile
```

- `--path raksa_core/sandbox` is the Docker build context. It holds
  `e2b.Dockerfile`, `requirements.txt`, `_raksa_boot.py` and `_raksa_probe.py`.
- `--dockerfile e2b.Dockerfile` is the path of the Dockerfile inside that
  context.
- `raksa-sandbox` is the template alias E2B creates or rebuilds in your
  account. The command is safe to run again after the dependency list or the
  scripts change; it rebuilds the same template.

### Where the template id is configured

E2B addresses a template by its alias, not by a separate numeric id. For Raksa
the alias is `raksa-sandbox`:

- It is the first argument of the `e2b template create` command above, which
  creates or updates the template in your E2B account.
- It is `TEMPLATE_NAME` in `raksa_core/sandbox/e2b_template.py`. The E2B runner
  (#33) will pass that alias to
  `AsyncSandbox.create(..., allow_internet_access=False)`.
- The account's API key is configured as `E2B_API_KEY` in `.env` (see
  `.env.example` and `raksa_core/settings.py`).

No template id, API key or canary value is baked into the image.

### Check the build

List the templates of the logged-in account to see the alias you just built:

```bash
e2b template list
```

A sandbox created from the template answers on `/__raksa_health` once the
runner has uploaded a target and started `_raksa_boot.py` inside it:

```bash
python /opt/raksa/_raksa_boot.py <entry-module>
```

The boot script serves `/__raksa_health` itself and passes every other request
to the target. Its failures print one JSON line with the exception type and a
short message and exit with a non-zero code.
