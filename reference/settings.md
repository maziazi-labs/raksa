---
description: Environment variables and the raksa.yaml file.
---

# Settings

## AI provider

| Variable | Meaning | Default |
| --- | --- | --- |
| RAKSA_LLM_API_KEY | Your key | Required |
| RAKSA_LLM_MODEL | The model to use | Required |
| RAKSA_LLM_BASE_URL | The provider's address | OpenRouter |
| RAKSA_FALLBACK_MODEL | Used when the first model fails | None |

## Sandbox

| Variable | Meaning | Default |
| --- | --- | --- |
| RAKSA_SANDBOX_PREFERENCE | auto, docker or daytona | auto |
| DAYTONA_API_KEY | Runs the app in Daytona's cloud | None |

## Limits for one run

| Variable | Meaning | Default |
| --- | --- | --- |
| RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS | Time for the whole run | 60 |
| RAKSA_MAX_LLM_CALLS | Requests to the AI model | 8 |
| RAKSA_MAX_PATCH_ATTEMPTS | Tries to write a fix, 2 at most | 2 |

## History and editor

| Variable | Meaning | Default |
| --- | --- | --- |
| RAKSA_LEDGER_PATH | Where past runs are stored | .raksa/ledger.sqlite3 |
| RAKSA_LEDGER_EPHEMERAL | Delete the history after the run | false |
| RAKSA_WORKSPACE_ROOT | The folder the editor tools may read | Current folder |

## raksa.yaml

Optional. Put it next to your app. Raksa refuses names it does not know.

| Name | Meaning |
| --- | --- |
| entry | The file that starts your app |
| env | Variables your app needs to start |
| smoke_requests | Normal requests that must keep working |
| tenant_a_headers | Headers that sign in the first test customer |
| seed | Makes a run repeatable |
| sqlite_seed | The database row that holds the planted secret |

{% hint style="danger" %}
Use only made-up values in this file. Never put a real password or key in it.
{% endhint %}

## Related pages

* [Prove a leak with the gate](../guides/gate.md)
* [Commands](commands.md)
