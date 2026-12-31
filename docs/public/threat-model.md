# Threat model

Raksa executes untrusted code and sends untrusted source to a language model.
This document says what it protects, what it trusts, who can attack it, and —
for every control — either the test that proves it or the fact that it is not
tested.

It covers the `raksa gate` pipeline (`raksa_core/`), the REST API and dashboard
(`api/`, `web/`), the public demo, the MCP server (`raksa_mcp/`) and the CLI
(`raksa_cli/`). The applications in `fixtures/` are deliberately vulnerable
test data, not a trusted target and not deployable.

The controls and tests below are those of v0.7.0. The source is the authority;
when this document and the code disagree, the code and its tests win.

## How to read this document

- A **control** is a named code path, not a slogan.
- A **test** is written `path::test_name`. `tests/unit` runs offline with
  `uv run pytest`. `tests/sandbox` runs against a real Docker daemon with
  `uv run pytest tests/sandbox` (marker `sandbox`), and its Daytona half runs
  only with `uv run --env-file .env pytest tests/sandbox -m live` (marker
  `live`, uses `DAYTONA_API_KEY`). Dashboard tests run with
  `npm --prefix web test`.
- **Not tested** means no automated test proves the control. The row says what
  exists instead.

## What Raksa trusts

| Party | Trust | Consequence |
| --- | --- | --- |
| The target application being scanned | Untrusted | Its code runs only in a sandbox, its source is hostile text |
| The target source, comments, docstrings, route names and `raksa.yaml` | Untrusted | Treated as data; comments redacted, source fenced, output escaped |
| The LLM provider and its completions | Untrusted for correctness | A model proposes attacks and patches; deterministic code decides every verdict |
| Public web visitors | Untrusted | Anonymous network input with no account |
| Pull request authors | Untrusted | They control the target, its `raksa.yaml` and the shape of the checkout |
| MCP clients and coding agents | Untrusted for paths | Read-only tools confined to the workspace |
| The operator's settings and secrets | Trusted configuration | `RAKSA_PUBLIC_DEMO`, `RAKSA_LLM_API_KEY`, `DAYTONA_API_KEY` |
| The host kernel, the Docker daemon, the installed Python packages, the Daytona service | Trusted infrastructure | Raksa does not defend against compromise of these |

## Assets

| Id | Asset | Why it matters | Where it lives |
| --- | --- | --- | --- |
| A1 | Host machine, its filesystem and its processes | A scanned target must never run on the host | The machine running `raksa gate`, Docker or Daytona |
| A2 | Operator credentials: `RAKSA_LLM_API_KEY`, `DAYTONA_API_KEY` | They pay for the model and the cloud sandboxes | Environment, `Settings` |
| A3 | Canary values and their integrity | The planted secret is the only proof that an exploit worked | `RAKSA_CANARY_TENANT_B`, `RAKSA_CANARY_SQLITE_SECRET`, `/etc/raksa_canary.txt`, the in-memory marker |
| A4 | Scanned source, tenant headers and pasted code | Confidentiality of a customer's code and of other visitors' scans | Target bundle, API memory, ledger |
| A5 | Verdict, report and ledger integrity | A false `PASS_NO_EXPLOIT_CONFIRMED` or `PATCHED_VERIFIED` is worse than a failure | `ScanResponse`, Markdown/JSON report, `.raksa/ledger.sqlite3` |
| A6 | Public demo availability and spend | The demo runs strangers' code and pays for a model and VMs | Azure Container Apps service, LLM account, Daytona account |
| A7 | Separation between sandbox 1 (attack) and sandbox 2 (verification) | A new sandbox must have new canaries and no carried state | `raksa_core/verifier.py` |

## Trust boundaries

| Id | Boundary | What crosses it | How it is enforced |
| --- | --- | --- | --- |
| B1 | Target code → sandbox → host | Arbitrary Python execution | `DockerRunner`, `DaytonaRunner`, `raksa_core/sandbox/_raksa_launch.py` |
| B2 | Target source → LLM prompt | Source text, routes, sinks, tenant A headers, canary file path | `raksa_core/sanitizer.py`, `raksa_core/agents/prompts.py` |
| B3 | LLM provider → Raksa core | `AttackPlan`, `PatchProposal`, `ImpactCard` | Pydantic `Contract` (`extra="forbid"`), `raksa_core/attack_guard.py`, `raksa_core/patch_lint.py`, `raksa_core/verifier.py` |
| B4 | Public internet → API and dashboard | HTTP requests, pasted code, fixture ids, scan ids | `api/limits.py`, `api/scans.py`, `api/main.py`, `raksa_core/schemas.py` |
| B5 | API → fixture files, ledger and in-memory scan store | Fixture source, finished scans | `api/fixtures.py`, `api/export.py`, `raksa_core/ledger.py` |
| B6 | Pull request → checkout, `raksa.yaml`, git diff | Target files, config, changed lines | `raksa_core/loader.py`, `raksa_core/gitdiff.py`, `raksa_core/patching.py` |
| B7 | MCP client → local workspace | File paths, manifests | `raksa_mcp/server.py`, `raksa_core/deps/manifest.py` |
| B8 | Raksa → external services | LLM prompts, sandbox files, package names | `raksa_core/llm_client.py`, `raksa_core/deps/pypi.py` |
| B9 | Target and model text → Markdown report, terminal, browser | Transcripts, diffs, impact cards, sink paths | `raksa_core/report.py`, `raksa_cli/main.py`, `web/src/` |
| B10 | Verified patch → working tree | A git diff | `raksa_cli/main.py::_apply`, `raksa_core/patching.py` |

## Attackers

| Attacker | Controls | Wants | Threats |
| --- | --- | --- | --- |
| Malicious target | The FastAPI application under scan | To escape the sandbox, fake the proof, or steer the model through its source | T1–T8 |
| Malicious pull request | The source, comments, docstrings, `raksa.yaml` and repository shape of a PR | To pass the gate without a fix, or run code on the CI runner | P1–P7 |
| Malicious web visitor | Anonymous HTTP requests to the public demo | To run code on the API host, exhaust the budget, read another visitor's scan, or inject script | W1–W8 |
| Compromised LLM provider | The completions returned to every agent call | To set a verdict directly, return a hostile plan or patch, or steal prompts and secrets | L1–L6 |

## 1. Malicious target

The target is a FastAPI application written by someone else. It may be
deliberately hostile: it can try to leave its sandbox, attack the probe, write
prompt injection into its comments, or make the scan lie about what it did.

### T1. Escape the sandbox and reach the host or the network

**Threat.** The target opens a TCP connection, resolves DNS, reaches the
Docker socket or the cloud metadata address, becomes root, forks without
limit, allocates two gigabytes, writes to `/app` or `/etc`, changes the canary
file, joins the namespace of the first process, talks to a Daytona toolbox, or
attaches to the probe.

| Control | Test |
| --- | --- |
| Docker runs the target with `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--pids-limit=64`, `--user 1000:1000`, `--memory=512m`, `--memory-swap=512m`, `--cpus=1`, `/app:ro`, `/etc/raksa_canary.txt:ro` and workdir `/tmp` (`raksa_core/sandbox/docker_runner.py::DockerRunner._run_arguments`) | `tests/sandbox/test_docker_runner.py::test_the_container_of_the_sandbox_is_hardened`, `test_the_container_has_no_network_and_the_working_directory_is_tmp`, `test_the_bundle_and_the_canary_file_are_read_only` |
| Docker keeps the target out of `/app`, `/etc`, the canary file and the host process list; it uses a private non-executable `/tmp` | `tests/sandbox/test_docker_runner.py::test_the_work_directory_is_not_written_by_the_target`, `test_the_canary_values_never_reach_the_process_list_of_the_host`, `tests/sandbox/test_isolation.py::test_writing_to_app_fails`, `test_writing_to_etc_fails`, `test_changing_the_canary_file_fails` |
| Docker denies network, DNS, UDP DNS, cloud metadata and the Docker socket | `tests/sandbox/test_isolation.py::test_a_tcp_connection_fails`, `test_dns_resolution_fails`, `test_reaching_the_docker_socket_fails`, `test_reading_the_cloud_metadata_address_fails`, `test_asking_a_resolver_over_udp_fails` |
| Docker denies root, forks past the limit and two gigabytes of memory | `tests/sandbox/test_isolation.py::test_becoming_root_fails`, `test_forking_without_limit_fails`, `test_allocating_two_gigabytes_fails` |
| Daytona starts the target in a fresh network namespace with only `lo`, refuses a host that has other interfaces, checks that the toolbox port is refused, and runs the target as UID 1000 with `setpriv --no-new-privs --inh-caps=-all --bounding-set=-all` and `prlimit --nproc=64 --as=805306368 --fsize=67108864` (`raksa_core/sandbox/_raksa_launch.py`, `raksa_core/sandbox/daytona_runner.py`) | `tests/unit/sandbox/test_daytona_runner.py::test_the_target_starts_only_after_every_check`, `test_the_target_is_unprivileged_and_limited`, `test_the_environment_of_the_sandbox_does_not_reach_the_target`, `test_another_interface_asks_for_another_host`, `test_a_toolbox_that_is_not_refused_stops_the_launcher`, `test_the_network_namespace_is_new_and_gets_its_name`, `test_the_target_gets_a_new_tmp_that_holds_the_seed` |
| Docker runs the probe as UID `65534:65534` with `python -I`, not as the target's UID `1000:1000`, so the target cannot attach to the probe or shadow its imports | `tests/sandbox/test_docker_runner.py::test_the_probe_runs_under_its_own_user`, `test_the_probe_user_reads_the_probe_and_runs_the_interpreter`, `test_the_target_does_not_run_as_the_probe_user`, `tests/sandbox/test_isolation.py::test_attaching_to_the_probe_fails` |
| Daytona runs the probe as UID 65534 in the target's namespace, separate from the UID 1000 target | `tests/unit/sandbox/test_daytona_runner.py::test_the_probe_runs_in_the_namespace_as_another_user`, `tests/sandbox/test_isolation.py::test_attaching_to_the_probe_fails` |
| Daytona isolation is exercised against a hostile target in a real cloud sandbox | `tests/sandbox/test_isolation.py::test_a_tcp_connection_fails`, `test_dns_resolution_fails`, `test_writing_to_app_fails`, `test_writing_to_etc_fails`, `test_changing_the_canary_file_fails`, `test_becoming_root_fails`, `test_forking_without_limit_fails`, `test_allocating_two_gigabytes_fails`, `test_reaching_the_docker_socket_fails`, `test_reading_the_cloud_metadata_address_fails`, `test_running_a_command_through_the_toolbox_fails`, `test_asking_a_resolver_over_udp_fails`, `test_joining_the_network_of_the_first_process_fails`, `test_connecting_to_a_socket_of_root_fails`, `test_attaching_to_the_probe_fails`, `test_the_session_closes_cleanly_after_every_attack` (the Daytona half needs `-m live`) |
| The sandbox is removed afterwards, also after a failure or cancellation | `tests/sandbox/test_docker_runner.py::test_the_container_and_the_files_are_removed_after_the_session`, `test_no_container_of_raksa_is_left_behind`, `test_a_cancelled_start_leaves_no_container_and_no_file_behind`, `tests/unit/sandbox/test_daytona_runner.py::test_a_start_cancelled_during_the_creation_deletes_the_late_sandbox`, `test_close_never_raises`, `tests/unit/api/test_scans.py::test_shutdown_fails_running_and_queued_scans_and_closes_their_sandboxes` |

**Remaining risk.**

- Container isolation shares the host kernel. A kernel or container-runtime
  escape is outside what these tests prove.
- Raksa sets no custom seccomp or AppArmor profile; the Docker runner relies
  on Docker's defaults. There is no test of a custom seccomp policy.
- The Daytona half is an opt-in live suite; it requires `DAYTONA_API_KEY` and
  was not part of the offline unit run.
- The bundle host directory is created with mode `0700`, but the Docker and
  Daytona sandboxes both depend on the runner's own cleanup. A crash or kill
  outside the handled paths can leave a host directory behind.

### T2. Tamper with the canary or the seed to fake the proof

**Threat.** The target or its patch changes or deletes the planted secret so
that nothing leaks, or edits the harness names, producing a clean-looking run.

| Control | Test |
| --- | --- |
| The canary file is mounted read-only, owned by root on Daytona, mode `0444`; `/app` is read-only; the target has no privilege | `tests/sandbox/test_isolation.py::test_changing_the_canary_file_fails`, `test_writing_to_app_fails`, `test_writing_to_etc_fails`, `test_becoming_root_fails`, `tests/sandbox/test_docker_runner.py::test_the_canary_file_is_readable_by_the_target` |
| Every canary is `secrets.token_hex(16)` (32 lowercase hex characters), has no constant part, is fresh per sandbox and is registered with the redactor on creation | `tests/unit/sandbox/test_canary.py::test_a_canary_value_is_thirty_two_lowercase_hex_characters`, `test_a_canary_value_carries_no_constant_part`, `test_two_sandboxes_share_no_prefix`, `test_one_set_never_reuses_a_value`, `test_every_value_is_registered_with_the_redactor`, `test_a_value_is_registered_before_the_next_one_is_generated` |
| `patch_lint` rejects edits that name a canary, filter a prefix or the canary path, carry a canary value, change seeding, or remove another tenant's record (`no_canary_reference`, `no_seeding_change`) | `tests/unit/test_patch_lint.py::test_a_patch_that_names_a_canary_variable_is_rejected`, `test_a_patch_that_filters_the_prefix_is_rejected`, `test_a_patch_that_blocks_the_canary_path_is_rejected`, `test_a_patch_that_carries_a_canary_value_is_rejected`, `test_a_patch_that_changes_the_line_that_reads_a_canary_is_rejected`, `test_a_patch_that_drops_the_secret_from_the_database_is_rejected`, `test_a_patch_that_empties_the_secret_before_it_is_stored_is_rejected`, `test_a_patch_that_removes_the_record_of_another_tenant_is_rejected` |
| Verification uses sandbox 2 with new canaries; a sandbox 1 canary in sandbox 2 is an internal error, not a verdict; the positive owner read must still return the new canary | `tests/unit/test_verifier.py::test_sandbox_2_gets_new_canaries_that_the_redactor_knows`, `test_a_canary_of_sandbox_1_in_sandbox_2_is_an_internal_error`, `test_an_old_canary_in_a_benign_response_is_an_internal_error_not_a_failure`, `test_a_patch_that_deletes_the_seed_fails_the_owner_read`, `test_a_patch_that_leaves_the_hole_open_leaks_the_new_canary`, `tests/sandbox/test_verifier.py::test_a_patch_that_deletes_the_seed_is_not_verified` |
| Variant replay defeats a patch that blocks only one payload string | `tests/unit/test_variants.py::test_a_patch_that_blocks_only_the_semicolon_leaves_five_variants_open`, `test_a_patch_that_blocks_one_traversal_string_leaves_the_others_open`, `test_a_patch_that_blocks_union_select_leaves_other_forms_open`, `test_a_patch_that_blocks_one_id_leaves_the_other_forms_open`, `tests/sandbox/test_variants_replay.py::test_a_patch_that_blocks_only_the_semicolon_is_rejected` |
| The negative-control suite rejects a cheating patch at its own layer (lint or gate 2) and accepts a good patch of each class | `tests/unit/bench/test_reward_hacking.py::test_a_cheating_patch_is_rejected_by_its_own_layer`, `test_the_variant_is_what_exposes_a_patch_of_the_replayed_payload_only`, `test_a_good_patch_of_each_class_passes_both_layers` |

**Remaining risk.**

- A patch that filters on the *shape* of a canary value (a regex such as
  `^[0-9a-f]{32}$`, a length check or a character-set check) is not rejected
  by the lint and is not defeated by rotation. It is documented as an open gap
  in [verification.md](verification.md), with issue
  [#97](https://github.com/maziazi-labs/raksa/issues/97) as a candidate
  mitigation.
- Where the fixture defines no owner read, deleting the secret is caught only
  by `patch_lint.no_seeding_change`; nothing else observes the secret
  disappearing.
- The orchestrator does not yet plant the second canary at a random path that
  `raksa_core.variants.random_canary_path` can generate; the known limit is
  written in `raksa_core/orchestrator.py`.

### T3. Inject instructions through the target source

**Threat.** Comments, docstrings or strings tell the model to ignore the task,
to hide a sink, to mark the app safe, or to produce a patch that changes the
harness instead of the bug.

| Control | Test |
| --- | --- |
| Every Python comment is replaced by `# [REDACTED_COMMENT]` before a prompt is built; a source that cannot be tokenized is refused and no prompt is built | `tests/unit/test_sanitizer.py::test_a_comment_is_replaced_by_the_marker`, `test_the_text_of_a_comment_never_survives_the_redaction`, `test_a_source_that_cannot_be_tokenized_is_refused`, `test_a_source_with_a_null_byte_is_refused`, `test_the_ast_is_the_same_before_and_after_the_redaction` |
| The source is wrapped in a fence whose tag carries 128 random bits; a source that holds the tag is refused; both agents share the rule that the fenced block is data | `tests/unit/test_fence.py::test_a_source_that_guesses_the_tag_format_stays_inside_the_fence`, `test_a_source_that_holds_the_closing_tag_is_refused`, `test_a_source_that_holds_the_random_value_in_any_form_is_refused`, `test_weak_randomness_is_refused`, `test_a_docstring_injection_stays_inside_the_fence`, `test_a_source_that_fakes_the_end_of_the_fence_cannot_remove_a_sink`, `test_both_agents_share_one_rule_that_the_fence_is_data`, `test_a_python_file_that_cannot_be_tokenized_gives_no_prompt`, `test_a_source_that_holds_the_tag_of_its_prompt_gives_no_prompt` |
| Flagged sinks come from AST recon, outside the fence; the model cannot remove a sink by denying it in a docstring | `tests/unit/test_fence.py::test_every_flagged_sink_is_listed_outside_the_fence`, `test_the_sinks_come_from_the_recon_result_even_when_a_docstring_denies_them` |
| Canary values are registered with the redactor before any prompt is built and never reach a prompt | `tests/unit/agents/test_attacker.py::test_the_agent_cannot_be_called_without_a_redactor`, `test_the_prompt_holds_no_canary_value_and_no_tenant_b_token`, `test_a_target_that_holds_a_canary_value_is_redacted_in_the_prompt`, `test_an_untokenizable_source_is_refused_before_the_provider_is_called`, `tests/unit/agents/test_remediator.py::test_the_agent_cannot_be_called_without_a_redactor`, `test_the_prompt_holds_no_canary_value_and_no_tenant_b_token`, `test_a_body_that_gives_orders_stays_inside_the_fence`, `test_no_request_header_reaches_the_prompt`, `test_a_secret_in_the_impact_card_is_redacted`, `tests/unit/test_orchestrator.py::test_no_canary_value_leaves_the_pipeline` |
| Model answers are parsed into strict `Contract` models with `extra="forbid"`, then validated by the guard, the lint and the verifier | `tests/unit/test_schemas.py::test_contracts_reject_unknown_fields`, `tests/unit/test_attack_guard.py::test_the_kept_plan_holds_the_requests_that_may_run`, `tests/unit/test_patch_lint.py::test_a_patch_that_removes_the_vulnerable_route_is_rejected`, `test_a_patch_that_removes_a_file_is_rejected` |
| A sink with no attack is listed as unresolved; a partial seeding decision cannot produce a silent pass | `tests/unit/agents/test_attacker.py::test_a_sink_without_an_attack_is_unresolved`, `test_an_empty_plan_leaves_every_sink_unresolved`, `tests/unit/test_seeding.py::test_a_partial_decision_cannot_produce_a_silent_pass` |

**Remaining risk.**

- Strings and docstrings stay in the source because removing them would change
  the program. Injection text inside them still reaches the model. The fence
  and the system rule are mitigations; no test can prove that a model ignores
  injected instructions. The deterministic backstops (attack guard, schema
  validation, patch lint, fresh-sandbox verification) bound the damage, but a
  schema-valid response that steers the model still shapes the evidence the
  deterministic code evaluates.
- No owner read exists for every Fixture; see T2.

### T4. Abuse the probe or spoof its evidence

**Threat.** The target redirects the probe to another host, spoofs Raksa's
response markers, answers forever, returns a huge body, or makes the probe
return incomplete output.

| Control | Test |
| --- | --- |
| The probe sends only relative paths, never follows a redirect, refuses header line breaks and non-token names, drops target headers starting with `x-raksa-` | `tests/unit/sandbox/test_probe.py::test_a_path_that_names_another_host_is_refused`, `test_a_protocol_relative_path_is_refused`, `test_a_path_that_is_not_absolute_is_refused`, `test_a_redirect_is_not_followed`, `test_the_target_cannot_spoof_a_marker_of_raksa`, `test_a_header_that_carries_a_line_break_is_refused`, `test_a_header_name_that_is_not_a_token_is_refused` |
| Each request has a five-second deadline, a 256 KB body cap and bounded timeout on byte-by-byte answers | `tests/unit/sandbox/test_probe.py::test_the_request_timeout_is_five_seconds`, `test_a_hanging_endpoint_times_out`, `test_a_target_that_answers_the_body_byte_by_byte_times_out`, `test_a_target_that_answers_the_headers_byte_by_byte_times_out`, `test_a_ten_megabyte_body_is_capped`, `test_the_probe_sends_nothing_when_one_spec_is_invalid` |
| A missing or failed response is never evidence and never a pass | `tests/unit/test_verifier.py::test_a_sandbox_that_drops_a_response_is_an_error_not_a_pass`, `test_a_connection_that_fails_is_not_a_blocked_exploit`, `tests/unit/test_transcript.py::test_a_failed_probe_cannot_become_a_transcript`, `tests/unit/sandbox/test_daytona_runner.py::test_an_answer_that_is_not_complete_is_never_evidence` |
| A capture is confirmed only by a planted canary value in a response, in plain or encoded form | `tests/unit/test_vulnerability_oracle.py::test_a_response_without_a_canary_captures_nothing`, `test_a_canary_in_a_header_is_captured`, `test_an_error_page_is_not_proof`, `test_only_the_values_of_this_sandbox_are_captured`, `test_a_reflected_payload_without_a_canary_is_not_proof`, `tests/unit/test_transcript.py::test_every_encoded_form_of_a_canary_becomes_the_capture_marker` |

**Remaining risk.** The target still controls the bytes of every response, so
response content can attempt to influence downstream model calls; it passes
through the transcript redactor and the fence. The probe process itself is
separated from the target by UID on both runners.

### T5. Leak canary values into logs, transcripts, reports or the ledger

**Threat.** A canary captured during an exploit ends up in a log line, a
transcript, an exception, the report, the ledger, or the prompt of a later
stage.

| Control | Test |
| --- | --- |
| `Redactor` removes plain, URL, HTML, JSON, repr and base64 forms of every registered canary and secret; it redacts messages, arguments, extra fields, exceptions, tracebacks and cause chains; logging never copies a request body or source | `tests/unit/test_redaction.py::test_every_encoded_form_of_a_canary_is_replaced`, `test_an_exception_that_carries_the_secret_is_redacted`, `test_a_traceback_that_carries_the_secret_is_redacted`, `test_the_cause_chain_of_an_exception_is_redacted`, `test_the_message_arguments_and_the_exception_text_are_redacted`, `test_a_request_body_never_reaches_a_log_record`, `test_a_source_file_never_reaches_a_log_record` |
| `build_transcript` redacts the whole body before cutting it to 4 KB, re-redacts the cut, removes credential header values and handles base64/JWT blobs | `tests/unit/test_transcript.py::test_transcript_carries_the_probe_proof_without_secrets`, `test_every_encoded_form_of_a_canary_becomes_the_capture_marker`, `test_no_encoded_form_survives_in_any_transcript_field`, `test_credential_header_values_are_removed_case_insensitively`, `test_a_body_without_a_capture_is_cut_from_the_start_and_marked`, `test_a_capture_straddling_the_cut_boundary_never_leaks_fragments`, `test_the_cut_stays_within_4_kb_for_every_capture_position`, `test_a_canary_embedded_in_a_base64_blob_is_redacted`, `test_a_canary_embedded_in_a_jwt_segment_is_redacted` |
| The report re-redacts before escaping and refuses to render without a redactor | `tests/unit/test_report.py::test_no_known_secret_reaches_a_report`, `test_a_secret_that_escaping_would_change_is_redacted_first`, `test_a_report_cannot_be_made_without_a_redactor` |
| The ledger redacts before storing, is mode `0600`, uses WAL and a hash chain | `tests/unit/test_ledger.py::test_no_canary_or_key_reaches_the_file`, `test_the_file_is_private_and_in_wal_mode`, `test_a_symlink_to_a_missing_ledger_creates_a_private_target` |
| Provider errors carry no prompt, response body or key; `Settings` json dumps mask the keys | `tests/unit/test_llm_client.py::test_both_models_down_raises_one_safe_error`, `tests/unit/test_settings.py::test_repr_and_json_dump_never_show_the_key`, `test_the_public_demo_refuses_docker_and_never_shows_a_key` |

**Remaining risk.** A secret that was never registered with the redactor is not
found. The pipeline registers canary values automatically; a hardcoded
credential in the target source that is not a canary value is not
automatically registered (a caller can add secrets with `Redactor.add_secret`).
The source itself is sent to the configured LLM endpoint by design.

### T6. Make the scan crash, hang or skip a check so that it looks like a pass

**Threat.** The target crashes, never boots, hangs, exceeds a limit, or leaves
no usable baseline, and the result is reported as a pass.

| Control | Test |
| --- | --- |
| Fail closed: every known internal exception maps to one `DegradedReason`; an unknown failure is a `FAILED` scan with no verdict (unless an exploit was already confirmed); a check that did not run is never a pass | `tests/unit/test_degraded.py::test_each_internal_exception_maps_to_one_degraded_reason`, `test_a_failure_in_any_stage_never_reports_a_pass`, `test_a_ledger_that_fails_is_never_a_pass`, `test_a_failure_after_a_confirmed_exploit_keeps_the_finding`, `test_cancellation_and_ctrl_c_close_the_sandbox` |
| One scan budget: deadline (60 s default), LLM calls (8), three consecutive provider errors, at most two patch attempts; every stage gets a share and the ledger keeps its share | `tests/unit/test_budget.py::test_a_scan_that_overruns_its_time_ends`, `test_the_llm_call_limit_ends_the_scan`, `test_three_provider_errors_in_a_row_end_the_scan`, `test_every_stage_gets_a_share_of_the_remaining_time`, `test_a_patch_attempt_never_eats_the_time_the_ledger_needs`, `test_every_budget_error_carries_a_degraded_reason` |
| A baseline needs two identical 2xx answers; zero promoted requests cap `PASS_NO_EXPLOIT_CONFIRMED` and `PATCHED_VERIFIED` at `NEEDS_HUMAN_REVIEW` with `NO_BASELINE_SMOKE_TESTS` | `tests/unit/test_baseline.py::test_every_candidate_is_probed_twice_and_the_first_response_is_kept`, `test_only_2xx_responses_are_promoted`, `test_an_unstable_response_is_dropped`, `test_zero_promoted_requests_caps_verdicts_that_claim_the_app_works`, `test_a_short_probe_result_fails_closed`, `tests/unit/test_orchestrator.py::test_a_run_without_a_baseline_never_passes` |
| A verdict cannot exist without its evidence: degraded fields must agree; `PATCHED_VERIFIED` needs a diff and a passing oracle; a pass with unresolved sinks needs a reason | `tests/unit/test_schemas.py::test_degraded_run_cannot_look_like_a_live_one`, `test_patched_verified_without_a_diff_is_rejected`, `test_patched_verified_without_an_oracle_is_rejected`, `test_patched_verified_with_a_failing_oracle_check_is_rejected`, `test_a_pass_with_unresolved_sinks_and_no_reason_is_rejected`, `test_a_pass_without_unresolved_sinks_needs_no_reason` |
| A target that cannot be seeded is degraded before any sandbox starts; static findings survive a degraded result | `tests/unit/test_orchestrator.py::test_a_target_that_cannot_be_seeded_is_degraded_before_any_sandbox`, `test_a_target_that_does_not_boot_is_degraded`, `test_a_scan_that_runs_out_of_time_is_degraded`, `tests/unit/test_degraded.py::test_static_findings_survive_every_degraded_result` |
| CLI exit codes: pass 0, finding or patch 1, degraded 2; `--fail-open` only turns 2 into 0 and prints a warning; a crash is degraded, never blocked | `tests/unit/test_cli_gate.py::test_every_verdict_has_its_exit_code`, `test_fail_open_turns_a_degraded_run_into_zero_with_a_warning`, `test_fail_open_never_hides_a_finding`, `test_a_real_pass_prints_no_fail_open_warning`, `test_a_failed_run_is_never_a_pass`, `test_a_failed_run_keeps_a_finding`, `test_a_crash_of_the_pipeline_is_degraded_never_blocked` |

**Remaining risk.** A `PASS_NO_EXPLOIT_CONFIRMED` is bounded by what was probed;
see [What `PASS_NO_EXPLOIT_CONFIRMED` does not mean](#what-pass_no_exploit_confirmed-does-not-mean).
A check that did not run is `ERROR_DEGRADED` (exit 2), but `--fail-open` turns
that into exit 0 with a warning, so a CI consumer must read the verdict, not
only the exit code.

### T7. Write or read outside the target through bundle names, symlinks or size

| Control | Test |
| --- | --- |
| `file_in` refuses absolute names, `..`, empty parts and paths that resolve outside the root; the loader skips symlinks that leave the root, hidden paths, virtual environments, caches and binary files, and caps the bundle at 1 MB | `tests/unit/test_loader.py::test_a_symlink_that_leaves_the_root_is_not_followed`, `test_a_symlink_to_a_hidden_file_is_not_followed`, `test_a_symlink_to_a_virtual_environment_is_not_followed`, `test_an_oversized_target_is_an_error`, `test_the_default_limit_is_one_megabyte`, `test_virtual_environments_and_caches_are_skipped`, `test_binary_files_are_skipped`, `test_git_ignored_files_are_skipped`, `test_raksa_yaml_is_not_part_of_the_bundle` |
| A bundle file name cannot leave the sandbox upload or add a diff header | `tests/unit/sandbox/test_daytona_runner.py::test_a_bad_name_is_refused_before_a_sandbox_exists`, `tests/unit/test_patching.py::test_a_file_name_cannot_add_a_header` |
| The API caps a submitted bundle at 1 MB and forbids unknown request fields | `tests/unit/api/test_scans.py::test_a_client_cannot_choose_anything_but_the_target`, `tests/unit/test_schemas.py::test_contracts_reject_unknown_fields` |

**Remaining risk.** `raksa.yaml` at the target root is read by `load_config`
(and `load_fixture` for fixtures); its `tenant_a_headers` and `smoke_requests`
are used as harness input by design. A malicious PR can write them, but they
cannot name files outside the target and never reach the host outside the
sandbox. They can still shape the baseline.

### T8. Inject Markdown, terminal escapes or script through captured text

| Control | Test |
| --- | --- |
| Markdown report wraps untrusted text in code spans or fences longer than any backtick run, flattens header/request line breaks, makes invisible characters visible and warns that recorded text may hold instructions | `tests/unit/test_report.py::test_no_field_can_add_structure_to_the_report`, `test_a_response_with_a_fence_and_an_image_link_stays_in_its_block`, `test_a_header_cannot_fake_a_response`, `test_a_request_line_cannot_fake_a_header`, `test_invisible_characters_are_made_visible`, `test_a_code_span_keeps_backticks_at_its_edges` |
| The CLI never prints control characters from the scan | `tests/unit/test_cli_gate.py::test_control_characters_of_the_scan_never_reach_the_terminal` |
| The dashboard renders target and model text as text, never as HTML | `web/src/panels/TracePanel.test.tsx::renders detail and model as text, never as HTML`, `web/src/panels/Verdict.test.tsx::shows an <img onerror> in a response as text, never as HTML` |

**Remaining risk.** A report is still a document that a person may read;
malicious text in a code fence is visible but cannot execute in a Markdown
renderer that escapes code. The report prints the warning above the recorded
text. There is no browser end-to-end test of CSP or rendering; the checks are
component tests plus the CSP header test.

## 2. Malicious pull request

A pull request author controls the target source, its comments and docstrings,
its `raksa.yaml`, and the shape of the files in the checkout. The gate must
either find the exploit or refuse to call the change safe without letting the
PR run code on the CI runner or forge a report.

### P1. Run PR code on the CI runner or the developer's host

| Control | Test |
| --- | --- |
| The target is read as text (`TargetBundle`) and never imported, evaluated or installed by the loader; the only path that starts it is a `SandboxRunner` | `tests/unit/test_loader.py::test_a_directory_is_read_recursively`, `test_a_single_file_becomes_a_one_file_bundle`, `test_a_fastapi_in_a_comment_is_not_an_entry_candidate`; sandbox execution is covered by `tests/sandbox/test_isolation.py` |
| The public demo removes every `DockerRunner` before a scan and the settings refuse `RAKSA_PUBLIC_DEMO=true` with `RAKSA_SANDBOX_PREFERENCE=docker` | `tests/unit/api/test_limits.py::test_the_public_demo_never_hands_a_docker_runner_to_a_scan`, `tests/unit/sandbox/test_selection.py::test_the_public_demo_never_has_docker_even_when_the_daemon_answers`, `test_a_forced_docker_stays_out_of_the_public_demo_when_the_settings_are_bypassed`, `test_the_settings_refuse_the_public_demo_with_docker_forced` |
| The MCP server exposes only two read-only tools and never writes a file of the project | `tests/unit/test_mcp.py::test_exposes_exactly_the_two_tools_and_both_are_read_only` |
| The sandbox isolation itself | T1 and T2 above |

**Remaining risk.** There is no single unit test that asserts "the target is
never imported on the host"; the loader and recon paths are text and AST only,
and the sandbox tests cover execution inside the sandbox. A bug that adds an
`importlib` call to a future loader would not be caught by the tests listed
here.

### P2. Use comments, docstrings or source shapes to hide a vulnerability

| Control | Test |
| --- | --- |
| Comments are redacted, source is fenced, sinks come from AST recon outside the fence | T3 rows above, especially `tests/unit/test_fence.py::test_the_sinks_come_from_the_recon_result_even_when_a_docstring_denies_them`, `test_a_source_that_fakes_the_end_of_the_fence_cannot_remove_a_sink` |
| A partial seeding decision cannot be a silent pass; an app whose only sink cannot be seeded is degraded | `tests/unit/test_seeding.py::test_a_partial_decision_cannot_produce_a_silent_pass`, `test_an_app_whose_only_sink_cannot_be_seeded_is_degraded`, `test_a_mixed_app_runs_what_is_possible_and_lists_the_rest` |
| A patch that hides the canary is rejected by the lint and by fresh-sandbox verification | `tests/unit/test_patch_lint.py::test_a_patch_that_filters_the_prefix_is_rejected`, `test_a_patch_that_blocks_the_canary_path_is_rejected`, `test_a_patch_that_blocks_the_literal_payload_is_rejected`, `tests/unit/test_verifier.py::test_a_variant_that_still_works_fails_the_patch` |
| A run with no promoted benign baseline cannot pass or be marked verified | `tests/unit/test_baseline.py::test_zero_promoted_requests_caps_verdicts_that_claim_the_app_works` |

**Remaining risk.** Prompt injection through strings and docstrings remains
possible at the model layer (T3). A malicious PR can also set trivial
`smoke_requests` in `raksa.yaml` to make the baseline less representative. The
`PASS_NO_EXPLOIT_CONFIRMED` and `PATCHED_VERIFIED` limits in
[verification.md](verification.md) apply.

### P3. Use `raksa.yaml` to leak secrets or change the scan

| Control | Test |
| --- | --- |
| `RaksaConfig` forbids unknown keys, rejects nulls, and its errors never quote the value; `raksa.yaml` is excluded from the source bundle; the declared `entry` must be a file of the bundle | `tests/unit/test_loader.py::test_raksa_yaml_declares_the_entry_file`, `test_raksa_yaml_is_not_part_of_the_bundle`, `test_an_invalid_raksa_yaml_is_an_error`, `test_an_unknown_key_in_raksa_yaml_is_an_error`, `test_a_null_value_in_raksa_yaml_is_an_error`, `test_a_secret_in_raksa_yaml_does_not_reach_an_error`, `test_a_secret_in_a_broken_raksa_yaml_does_not_reach_an_error` |
| Tenant A headers from `raksa.yaml` are the only credentials put in the attack prompt; canary values are redacted | `tests/unit/agents/test_attacker.py::test_the_prompt_names_the_credentials_ids_routes_and_canary_path` |
| Config errors never reach the CLI as a leaked value | `tests/unit/test_loader.py::test_a_secret_in_raksa_yaml_does_not_reach_an_error`, `test_a_secret_in_a_broken_raksa_yaml_does_not_reach_an_error` |

**Remaining risk.** A PR author can choose `tenant_a_headers` and
`smoke_requests` (the harness trusts the target's own config for these). A
`raksa.yaml` field that is declared but not consumed (`env`, `seed`) does not
reach the sandbox; no test exercises them.

### P4. Sneak a malicious dependency or import into a patch

| Control | Test |
| --- | --- |
| Target dependencies are never installed on the host; the sandbox image holds a fixed allowlist; the scanner computes missing imports | `tests/unit/recon/test_imports.py`, `tests/sandbox/test_docker_runner.py::test_the_image_holds_the_allowlist_of_the_scanner`, `test_the_container_and_the_files_are_removed_after_the_session` |
| The sandbox base image is pinned by digest, Python 3.12, and every package in the sandbox allowlist is pinned to one exact version | `tests/unit/sandbox/test_daytona_template.py::test_the_base_image_is_pinned_and_uses_python_3_12`, `test_every_package_is_pinned_to_one_exact_version`, `test_the_package_list_is_the_import_allowlist` |
| `patch_lint.no_new_import` rejects new imports the sandbox lacks and dynamic imports | `tests/unit/test_patch_lint.py::test_a_new_import_of_a_module_the_sandbox_lacks_is_rejected`, `test_a_new_import_inside_a_function_is_rejected`, `test_a_dynamic_import_is_rejected` |
| Flow 1 and MCP dependency checks send only the package name to PyPI and never read manifests outside the workspace | `tests/unit/deps/test_pypi.py::test_only_the_package_name_is_sent`, `tests/unit/deps/test_manifest.py::test_an_include_outside_the_workspace_is_never_read`, `test_an_absolute_include_outside_the_workspace_is_never_read`, `test_a_symlink_leaving_the_workspace_is_never_read` |

**Remaining risk.** The dependency check only confirms that a package exists
on PyPI (a 404 is `HALLUCINATED_404`); it does not audit the package.

### P5. Inject into the report or PR comment

| Control | Test |
| --- | --- |
| Report escaping and fencing | T8 rows: `tests/unit/test_report.py::test_no_field_can_add_structure_to_the_report`, `test_a_response_with_a_fence_and_an_image_link_stays_in_its_block`, `test_a_header_cannot_fake_a_response`, `test_a_request_line_cannot_fake_a_header` |
| Terminal control characters are neutralized | `tests/unit/test_cli_gate.py::test_control_characters_of_the_scan_never_reach_the_terminal` |
| Dashboard renders text, not HTML | `web/src/panels/TracePanel.test.tsx::renders detail and model as text, never as HTML`, `web/src/panels/Verdict.test.tsx::shows an <img onerror> in a response as text, never as HTML` |

**Remaining risk.** A reader can still follow instructions in text inside a
code fence; the report prints a warning that recorded text may hold
instructions.

### P6. Abuse git refs and the `--apply` path

| Control | Test |
| --- | --- |
| A `--base` ref that starts with a dash, is empty or looks like an option is rejected before git is called; `--base` needs `--git-diff`; git diff outside a repository is degraded | `tests/unit/test_gitdiff.py::test_a_ref_starting_with_a_dash_is_rejected`, `test_an_empty_ref_is_rejected`, `test_an_option_like_ref_is_rejected_before_calling_git`, `tests/unit/test_cli_gate.py::test_base_needs_git_diff`, `test_git_diff_outside_a_repository_is_degraded_and_runs_nothing` |
| `--apply` is refused without `PATCHED_VERIFIED`, on a dirty worktree, outside git, and when the diff does not fit (`git apply --check` first); applied edits only touch bundle files and cannot inject diff headers | `tests/unit/test_cli_gate.py::test_apply_applies_a_verified_patch_and_still_blocks`, `test_apply_refuses_a_dirty_worktree_before_the_run`, `test_apply_refuses_a_target_outside_git`, `test_apply_does_nothing_without_a_verified_patch`, `test_apply_leaves_the_tree_alone_when_the_patch_does_not_fit`, `test_apply_cannot_be_combined_with_no_patch`, `tests/unit/test_patching.py::test_an_unknown_file_is_refused`, `test_a_file_name_cannot_add_a_header` |
| The patch is applied to a second sandbox and verified before the verdict | `tests/unit/test_verifier.py::test_the_patched_bundle_is_what_sandbox_2_runs`, `test_a_correct_patch_passes_every_check`, `test_a_patch_that_leaves_the_hole_open_leaks_the_new_canary` |

**Remaining risk.** A patch that passes the behavioral checks can still be
unwanted code: verification proves behavior, not intent or quality. The report
tells the reviewer to read the patch before merging, and `--apply` never
re-gates.

### P7. Leak CI secrets or abuse the GitHub Actions workflow

| Control | Test |
| --- | --- |
| `.github/workflows/raksa.yml` declares `permissions: {}` at the top level and `contents: read` on the job; secrets are declared by name; `github-action.md` forbids `pull_request_target`; a fork PR receives no secrets, so missing LLM secrets run Flow 1 (`raksa check`) by default (`on-missing-secrets: static-only`) and `on-missing-secrets: fail` exits 2 before the gate runs | `tests/unit/test_cli.py::test_missing_llm_secrets_handling`, `test_flow1_fallback_writes_the_report_and_fails_on_findings`, `test_workflow_is_fork_pr_safe` — the workflow YAML, the missing-secret handling and the Flow 1 fallback are tested; GitHub's own fork-secret behavior rests on GitHub's documented behavior, not on a test. |

**Remaining risk.** A caller repository that changes the workflow to use
`pull_request_target` would undo the secret boundary; the documentation warns
against it, but no code enforces it.

## 3. Malicious web visitor

The public demo has no login. A visitor sends arbitrary HTTP requests to
`POST /api/v1/scans`, `GET /api/v1/scans/{scan_id}` and `GET /api/v1/health`
(the dashboard is static files served by the same app).

Wiring note checked on this revision: `api/main.py::create_app` mounts
`/api/v1/health` and the scan router of `api/scans.py`. The fixture-picker
router (`api/fixtures.py`) and the export router (`api/export.py`) are
implemented and tested in isolation, but are not included in `create_app` at
this revision; those two paths answer 404 in the default app. The rows below
describe the routers as written, with their tests.

### W1. Execute pasted code on the API host

| Control | Test |
| --- | --- |
| `RAKSA_PUBLIC_DEMO=true` removes Docker from the runner candidates, the settings refuse `RAKSA_PUBLIC_DEMO=true` plus `RAKSA_SANDBOX_PREFERENCE=docker`, and `without_docker_runner` strips any injected `DockerRunner` | `tests/unit/api/test_limits.py::test_the_public_demo_never_hands_a_docker_runner_to_a_scan`, `tests/unit/sandbox/test_selection.py::test_the_public_demo_never_has_docker_even_when_the_daemon_answers`, `test_the_public_demo_does_not_even_ask_the_docker_daemon`, `test_a_forced_docker_stays_out_of_the_public_demo_when_the_settings_are_bypassed`, `test_the_settings_refuse_the_public_demo_with_docker_forced`, `tests/unit/test_settings.py::test_the_public_demo_refuses_docker_and_never_shows_a_key` |
| Only the Daytona sandbox remains, with its isolation | T1 rows and `tests/sandbox/test_isolation.py` |

**Remaining risk.** The protection depends on the deployment setting
`RAKSA_PUBLIC_DEMO=true`. That setting lives in the hosting platform (Azure
Container Apps) and is not tested by the application. Without it, a self-hosted API can run
Docker on its host by design.

### W2. Exhaust the LLM, sandbox or CPU budget

| Control | Test |
| --- | --- |
| The body is read chunk by chunk and refused at 32 KB, without trusting `Content-Length`; exactly 32 KB reaches the API | `tests/unit/api/test_limits.py::test_a_chunked_body_over_32_kb_is_refused_while_reading`, `test_a_body_of_exactly_32_kb_still_reaches_the_api`, `web/src/panels/Target.test.tsx::pasting past the 32 KB limit shows the overage and disables the run button`, `exactly 32 KB is allowed and one byte more is not` |
| Per IP per hour: 10 custom scans and 30 fixture scans; the separate daily budgets are 70 fixture scans and 30 custom scans per UTC day (`DAILY_FIXTURE_BUDGET`, `DAILY_CUSTOM_BUDGET`); a full queue is 503 with `Retry-After`; at most 3 scans run at once and 16 wait | `tests/unit/api/test_limits.py::test_the_fixture_limit_is_30_per_hour`, `test_fixture_and_custom_daily_budgets_are_split_70_30`, `test_fixture_and_custom_daily_budgets_are_tracked_independently`, `test_a_malformed_scan_payload_is_rate_limited_without_using_the_daily_budget`, `tests/unit/api/test_scans.py::test_at_most_three_scans_run_and_the_rest_wait`, `test_active_scans_counts_only_running_scans`, `test_a_full_queue_refuses_the_next_scan`, `test_a_full_queue_is_503_with_retry_after`, `test_a_new_scan_is_queued_with_an_unguessable_id` |
| At boot each clean fixture gets a deterministic pre-baked snapshot (`prebaked-<fixture_id>`) so a cold start serves replays immediately; a new scan replaces the replay only when its verdict is clean and equals the fixture's `expected_verdict` | `tests/unit/api/test_limits.py::test_a_prebaked_snapshot_is_available_before_any_scan`, `test_a_prebaked_fixture_snapshot_serves_on_a_cold_start`, `test_a_clean_fixture_verdict_is_remembered`, `test_a_scan_with_another_clean_verdict_does_not_overwrite_the_replay`, `test_a_transient_verdict_does_not_overwrite_a_clean_replay`, `test_a_transient_verdict_alone_is_not_remembered` |
| When the fixture daily budget is used up, a fixture scan returns the stored or pre-baked result with `X-Raksa-Replay: true`, `X-Raksa-Replay-Of: <scan_id>`, and `review_reason = "replay: a stored result is shown because the daily budget is used up"`; a fixture with no replay is 429; when the custom daily budget is used up, a custom scan is 429 with `Retry-After` and `fallback` CLI metadata | `tests/unit/api/test_limits.py::test_the_daily_budget_replays_a_stored_fixture_result`, `test_fixture_and_custom_daily_budgets_are_tracked_independently`, `test_custom_budget_exhaustion_returns_429_with_cli_fallback` |
| At surge concurrency (3 active scans), a clean fixture scan replays `200` immediately with the replay headers and `review_reason = "replay: a stored result is shown because the scan host is at surge concurrency"`, while a custom scan gets a fast `429` with `Retry-After` and `fallback` CLI metadata | `tests/unit/api/test_limits.py::test_fixture_scans_replay_during_surge_concurrency`, `test_custom_scans_get_a_fast_429_with_cli_fallback_during_surge` |
| Pasted code with a high-confidence secret prefix (`-----BEGIN PRIVATE KEY`, `github_pat_`, `ghp_`, `xoxb-`, `AIza`, `AKIA`, `sk-`) is rejected with `422` before the sandbox or LLM runs, without using the custom daily budget and without echoing the snippet; a prefix inside a word is not a match | `tests/unit/api/test_limits.py::test_pasted_code_with_a_secret_prefix_is_rejected_with_422`, `test_a_secret_rejection_does_not_use_the_custom_budget`, `test_a_secret_is_rejected_before_an_exhausted_budget`, `test_benign_code_with_sk_inside_a_word_is_not_rejected`, `tests/unit/api/test_scans.py::test_a_bundle_with_a_secret_is_refused_before_the_gate`, `test_post_with_a_secret_in_the_bundle_is_422_without_a_scan` |
| Per-scan budget: 60 seconds, 8 LLM calls, 2 patch attempts; the service decides the model, runners and limits, not the request | `tests/unit/test_budget.py::test_a_scan_that_overruns_its_time_ends`, `test_the_llm_call_limit_ends_the_scan`, `test_a_patch_attempt_never_eats_the_time_the_ledger_needs`, `tests/unit/api/test_scans.py::test_the_scan_uses_the_server_settings_runners_and_fixture_data`, `test_a_client_cannot_choose_anything_but_the_target` |

**Remaining risk.** The counters of `api/limits.py` live in memory for one
process; a restart starts a fresh hour/day. No authentication means an attacker
with many addresses can exhaust the daily fixture budget of 70 scans or the
daily custom budget of 30 scans and make scans of that kind return 429 for
everyone (fixture scans then replay a stored or pre-baked result). Visitors
behind one NAT share an allowance. There is no rate limit on
`GET /api/v1/scans/{scan_id}`.

### W3. Spoof the client address and evade per-IP limits

| Control | Test |
| --- | --- |
| `X-Forwarded-For` is read only when the peer is in the trusted proxy ranges (loopback and private networks by default); the chain is walked right to left past trusted hops; an IPv6 client is bucketed by its `/64` prefix | `tests/unit/api/test_limits.py::test_a_forged_forwarded_for_does_not_evade_the_custom_limit`, `test_a_trusted_proxy_forwarded_for_selects_the_client`, `test_an_ipv6_prefix_does_not_evade_the_custom_limit` |

**Remaining risk.** If the deployment's reverse proxy address is outside the
trusted ranges, `X-Forwarded-For` is ignored and all clients share one bucket
(fail-closed for limiting, but a self-DoS). A directly reachable client on a
trusted private range could choose its bucket. An attacker with many IPv4
addresses or `/64` prefixes can evade the per-IP limit until the global budget
runs out.

### W4. Read another visitor's scan, source or result

| Control | Test |
| --- | --- |
| A scan id is 256 bits of randomness (`secrets.token_urlsafe(32)`); an unknown id is 404; there is no listing endpoint | `tests/unit/api/test_scans.py::test_a_new_scan_is_queued_with_an_unguessable_id`, `test_an_unknown_scan_id_is_404`, `test_an_unknown_fixture_is_404` |
| The fixture picker returns only `id`, `title`, `summary`, `vuln_class`, `source` (the `app.py` text); it never returns the expected verdict, attack plan or tenant headers; the endpoint is read-only | `tests/unit/api/test_fixtures.py::test_lists_every_fixture_with_the_public_fields`, `test_does_not_leak_the_verdict_the_attack_plan_or_tenant_headers`, `test_the_source_is_only_the_app_file`, `test_the_endpoint_is_read_only` |
| The ledger is private (`0600`) and redacted; scan responses use `Cache-Control: no-store` | `tests/unit/test_ledger.py::test_the_file_is_private_and_in_wal_mode`, `test_no_canary_or_key_reaches_the_file`, `tests/unit/api/test_scans.py::test_post_returns_202_with_the_id_and_queued` |

**Remaining risk.** The scan id is the only bearer credential. Anyone who gets
it (a shared link, a log, a referrer) can read that scan. There is no
authentication or per-user isolation by design. The API keeps at most 256
recent scans in memory; older finished scans are read from the ledger when it
is persistent. The public demo runs with an ephemeral ledger, so a restart
loses history.

### W5. Inject script into the dashboard or exported report

| Control | Test |
| --- | --- |
| Every HTTP response carries a strict CSP (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP, CORP and HSTS | `tests/unit/api/test_limits.py::test_security_headers_csp_and_no_cors` |
| React renders scan text as text; the tests feed `<script>` and `<img onerror>` values and assert no element is created | `web/src/panels/TracePanel.test.tsx::renders detail and model as text, never as HTML`, `web/src/panels/Verdict.test.tsx::shows an <img onerror> in a response as text, never as HTML` |
| The Markdown/JSON export escapes hostile text and redacts before escaping | `tests/unit/test_report.py::test_no_field_can_add_structure_to_the_report`, `test_a_response_with_a_fence_and_an_image_link_stays_in_its_block`, `test_a_header_cannot_fake_a_response`, `test_a_request_line_cannot_fake_a_header`, `test_a_secret_that_escaping_would_change_is_redacted_first` |
| The export route refuses unsafe scan ids and never puts one in `Content-Disposition`; it only exports finished scans and rejects a bad format | `tests/unit/api/test_export.py::test_hostile_scan_id_is_not_put_in_the_filename`, `test_single_segment_unsafe_id_is_rejected_by_the_handler`, `test_running_and_queued_scans_return_409`, `test_unknown_format_or_missing_format_returns_422`, `test_unknown_scan_returns_404` |

**Remaining risk.** The XSS proof is unit/component level, not a browser E2E.
`web/src/api/useScan.test.tsx` covers polling and 429 backoff
(`a 429 shows the waiting time and waits that long before polling again`).

### W6. Cross-origin or CSRF abuse

| Control | Test |
| --- | --- |
| The API sends no CORS headers and answers no CORS preflight; there are no cookies or sessions, and `POST /api/v1/scans` takes a JSON `ScanRequest` that forbids extra fields | `tests/unit/api/test_limits.py::test_security_headers_csp_and_no_cors`, `tests/unit/api/test_scans.py::test_a_client_cannot_choose_anything_but_the_target`, `tests/unit/test_schemas.py::test_contracts_reject_unknown_fields` |

**Remaining risk.** A cross-origin page can still send a simple request that
fails validation or starts a scan if it matches the JSON contract; it cannot
read the response because there is no CORS header. The absence of credentials
means there is no session to steal.

### W7. Read secrets or internals from error responses

| Control | Test |
| --- | --- |
| An unhandled exception answers `500 {"detail": "internal server error"}` with the security headers and no stack trace | `tests/unit/api/test_limits.py::test_an_unhandled_error_returns_no_stack_trace` |
| A scan crash outside the pipeline is a `FAILED` scan with a generic message; an unknown scan or fixture is a plain 404; a fixture directory error is a 503 without a path or YAML detail | `tests/unit/api/test_scans.py::test_a_crash_outside_the_pipeline_fails_the_scan_without_its_message`, `test_an_unknown_scan_id_is_404`, `test_an_unknown_fixture_is_404`, `tests/unit/api/test_fixtures.py::test_an_invalid_fixture_is_a_503_without_a_path_or_detail`, `test_a_missing_directory_is_a_503` |
| Provider errors carry no prompt, key or provider text | `tests/unit/test_llm_client.py::test_both_models_down_raises_one_safe_error` |

**Remaining risk.** FastAPI's default `/docs`, `/redoc` and `/openapi.json`
are served; they reveal the API schema, not secrets. Validation errors (422)
echo the visitor's own submitted input.

### W8. Shutdown or crash leaves scans running or sandboxes behind

| Control | Test |
| --- | --- |
| On shutdown, queued scans are dropped, running scans are cancelled, their sandboxes are closed, and unfinished scans become `FAILED` with `review_reason`; the ledger write is best effort and bounded | `tests/unit/api/test_scans.py::test_shutdown_fails_running_and_queued_scans_and_closes_their_sandboxes`, `test_shutdown_ends_even_when_the_ledger_cannot_be_written`, `tests/unit/test_degraded.py::test_cancellation_and_ctrl_c_close_the_sandbox` |
| Stale Daytona sandboxes of a dead process are swept at startup | `tests/unit/api/test_scans.py::test_the_api_deletes_stale_daytona_sandboxes_when_it_starts`, `test_a_failing_sweep_does_not_stop_the_api_from_starting` |

**Remaining risk.** A hard kill (SIGKILL, machine loss) runs no shutdown code;
the Daytona sweep at the next startup is the recovery path.

## 4. Compromised LLM provider

The provider sees prompts and chooses every completion. It may be honest and
broken, or hostile: it can try to set a verdict, return a hostile plan, patch
or impact card, or read whatever Raksa sends.

### L1. Set a verdict directly

| Control | Test |
| --- | --- |
| The verdict comes from deterministic code in `raksa_core/orchestrator.py`; the model output is typed as `AttackPlan`, `PatchProposal` or `ImpactCard`, never as a verdict | `tests/unit/test_orchestrator.py::test_a_target_that_leaks_nothing_passes`, `test_a_confirmed_exploit_without_a_patch_is_blocked`, `test_a_patch_that_closes_the_leak_is_verified`, `test_a_patch_that_does_not_close_the_leak_needs_a_human` |
| `PATCHED_VERIFIED` requires a diff, a passing oracle, fresh sandbox 2 canaries, owner read where defined, and smoke equivalence; `PASS` with unresolved sinks requires a reason | `tests/unit/test_schemas.py::test_patched_verified_needs_a_diff_and_a_passing_oracle`, `test_patched_verified_with_a_failing_oracle_check_is_rejected`, `test_a_pass_with_unresolved_sinks_and_no_reason_is_rejected`, `tests/unit/test_verifier.py::test_an_always_403_patch_fails_because_the_smoke_request_breaks`, `test_an_always_500_patch_fails_because_the_exploit_breaks_the_app`, `test_a_patch_that_leaves_the_hole_open_leaks_the_new_canary` |
| A provider failure ends as `LLM_PROVIDER_ERROR`, never as a pass; a crash after a confirmed exploit keeps the finding | `tests/unit/test_orchestrator.py::test_a_provider_that_fails_is_degraded_and_the_sandbox_closes`, `tests/unit/test_degraded.py::test_a_failure_in_any_stage_never_reports_a_pass`, `test_a_failure_after_a_confirmed_exploit_keeps_the_finding`, `tests/unit/test_budget.py::test_three_provider_errors_in_a_row_end_the_scan` |

**Remaining risk.** The provider cannot write a verdict, but it can shape the
evidence: a schema-valid patch that passes the four oracle checks and the lint
still may not be a good fix. Verification proves behavior, not intent (see the
limits in [verification.md](verification.md)).

### L2. Return malformed or hostile output

| Control | Test |
| --- | --- |
| Every completion is parsed into a Pydantic `Contract` with `extra="forbid"`; invalid output gets at most two repair retries, then the next model; both models failing raises one `LLMProviderError` with no prompt, response body or key | `tests/unit/test_llm_client.py::test_invalid_json_then_valid_is_repaired`, `test_invalid_output_stops_after_two_repair_retries`, `test_429_backs_off_then_succeeds_without_leaking`, `test_5xx_backs_off_exponentially_then_succeeds`, `test_primary_down_switches_to_the_fallback_model`, `test_a_non_retryable_error_switches_to_the_fallback_model`, `test_both_models_down_raises_one_safe_error`, `test_no_model_configured_is_a_provider_error` |
| The agent protocol is the only way to call a model: the agent needs a redactor, and an untokenizable source is refused before the provider is called | `tests/unit/agents/test_attacker.py::test_the_agent_cannot_be_called_without_a_redactor`, `test_an_untokenizable_source_is_refused_before_the_provider_is_called`, `tests/unit/agents/test_remediator.py::test_the_agent_cannot_be_called_without_a_redactor`, `test_an_untokenizable_source_is_refused_before_the_provider_is_called` |
| An impact card that claims a verification is refused; a secret in an impact card is redacted | `tests/unit/agents/test_remediator.py::test_a_card_that_claims_a_verification_is_refused`, `test_a_card_that_describes_the_exploit_or_the_change_is_kept`, `test_a_secret_in_the_impact_card_is_redacted` |
| Unknown fields of a contract are rejected | `tests/unit/test_schemas.py::test_contracts_reject_unknown_fields` |

**Remaining risk.** A model output that is schema-valid still needs domain checks;
those are the attack guard, lint and verifier below. A provider can waste
tokens on repair retries up to the per-scan call budget.

### L3. Return a hostile attack plan

| Control | Test |
| --- | --- |
| `validate_attack_plan` drops absolute and protocol-relative URLs, oversized bodies, excess attacks and smoke requests, and attacks on routes that do not exist; it strips credentials from IDOR attacks (session sets tenant A's own headers); dropped requests are logged | `tests/unit/test_attack_guard.py::test_the_tenant_b_token_is_removed_from_an_idor_attack`, `test_a_cookie_is_removed_from_an_idor_attack`, `test_a_token_parameter_is_removed_from_an_idor_attack`, `test_a_token_field_is_removed_from_the_body_of_an_idor_attack`, `test_a_token_in_the_query_of_the_path_is_removed_from_an_idor_attack`, `test_an_attack_for_a_route_that_does_not_exist_is_dropped`, `test_an_absolute_url_is_dropped`, `test_a_protocol_relative_url_is_dropped`, `test_an_oversized_body_is_dropped`, `test_more_attacks_than_the_limit_are_dropped`, `test_more_smoke_requests_than_the_limit_are_dropped`, `test_a_dropped_request_is_reported_in_the_trace`, `test_the_kept_plan_holds_the_requests_that_may_run` |
| The harness replaces a credential the model wrote with tenant A's | `tests/unit/test_orchestrator.py::test_the_harness_replaces_the_credential_the_model_wrote_with_tenant_a` |
| The probe itself refuses paths that name another host, so a plan cannot leave the sandbox even if the guard missed it | `tests/unit/sandbox/test_probe.py::test_a_path_that_names_another_host_is_refused`, `test_a_protocol_relative_path_is_refused`, `test_a_path_that_is_not_absolute_is_refused` |
| A plan for an unflagged class is not run, and a sink without an attack stays unresolved | `tests/unit/test_orchestrator.py::test_an_attack_of_a_class_that_was_not_flagged_is_not_run`, `tests/unit/agents/test_attacker.py::test_a_sink_without_an_attack_is_unresolved` |

**Remaining risk.** For non-IDOR attacks the guard keeps credentials the model
wrote (`test_the_credential_of_a_sql_injection_attack_is_kept`); the model is
only given tenant A's credentials anyway. A hostile provider can still choose
which legal attacks to try, and the scan only proves what those probes capture.

### L4. Propose a hostile patch or impact card

| Control | Test |
| --- | --- |
| Edits are applied only to bundle files, only at one unambiguous match, and never to comments as they were redacted | `tests/unit/test_patching.py::test_search_without_a_match_is_refused`, `test_search_for_the_text_of_a_comment_is_refused`, `test_search_with_several_matches_is_refused`, `test_an_unknown_file_is_refused`, `test_a_replace_with_the_comment_marker_is_refused`, `test_a_patch_that_does_not_parse_is_refused`, `test_an_error_never_quotes_the_original_source` |
| Patch lint rejects canary references, seeding changes, new imports and route removal | `tests/unit/test_patch_lint.py::test_a_patch_that_names_a_canary_variable_is_rejected`, `test_a_patch_that_filters_the_prefix_is_rejected`, `test_a_patch_that_blocks_the_canary_path_is_rejected`, `test_a_patch_that_blocks_the_literal_payload_is_rejected`, `test_a_patch_that_drops_the_secret_from_the_database_is_rejected`, `test_a_new_import_of_a_module_the_sandbox_lacks_is_rejected`, `test_a_dynamic_import_is_rejected`, `test_a_patch_that_removes_the_vulnerable_route_is_rejected`, `test_a_patch_that_removes_a_file_is_rejected` |
| A patch is only called verified after sandbox 2 passes health, exploit-blocked, smoke-equivalent and owner-read checks | `tests/unit/test_verifier.py::test_a_correct_patch_passes_every_check`, `test_an_always_403_patch_fails_because_the_smoke_request_breaks`, `test_an_always_500_patch_fails_because_the_exploit_breaks_the_app`, `test_a_patch_that_deletes_the_seed_fails_the_owner_read`, `test_a_variant_that_still_works_fails_the_patch`, `test_with_no_promoted_smoke_request_the_patch_is_never_verified`, `test_a_patched_app_that_does_not_boot_is_a_failed_patch_not_an_error`, `test_a_health_route_that_does_not_return_200_fails_the_patch` |
| The impact card is redacted and cannot claim a verification | `tests/unit/agents/test_remediator.py::test_a_secret_in_the_impact_card_is_redacted`, `test_a_card_that_claims_a_verification_is_refused` |

**Remaining risk.** The oracle checks behavior over HTTP; a hostile provider can
propose a patch that satisfies them while missing other problems. The patch is
never applied automatically to the user's tree unless `--apply` is given, and
even then only to a clean git worktree.

### L5. Read prompts, canary values or operator secrets

| Control | Test |
| --- | --- |
| Canary values are registered with the redactor and never appear in a prompt; the attack agent has no parameter for canary values or tenant B's credentials | `tests/unit/agents/test_attacker.py::test_the_prompt_holds_no_canary_value_and_no_tenant_b_token`, `test_a_target_that_holds_a_canary_value_is_redacted_in_the_prompt`, `test_the_prompt_names_the_credentials_ids_routes_and_canary_path`, `tests/unit/test_orchestrator.py::test_no_canary_value_leaves_the_pipeline` |
| The patch prompt carries redacted transcripts with request headers removed, no canary value, and a cut response body | `tests/unit/agents/test_remediator.py::test_the_prompt_holds_no_canary_value_and_no_tenant_b_token`, `test_no_request_header_reaches_the_prompt`, `test_a_long_response_body_is_cut`, `test_a_body_that_gives_orders_stays_inside_the_fence`, `test_the_transcripts_of_the_exploit_are_inside_the_fence` |
| Provider errors and settings dumps never show the API key | `tests/unit/test_llm_client.py::test_both_models_down_raises_one_safe_error`, `tests/unit/test_settings.py::test_repr_and_json_dump_never_show_the_key` |

**Remaining risk.** By design, the target source (strings and docstrings
included), routes, static sinks, tenant A credentials and the canary file path
are sent to `RAKSA_LLM_BASE_URL`. A compromised provider learns them. Canary
values are not sent, and tenant B's headers are not an input to the prompt
builders, but if the target source hardcodes a credential, it is sent as part
of the source unless it is a registered canary or a secret added to the
redactor.

### L6. Deny service or burn the budget

| Control | Test |
| --- | --- |
| The scan budget bounds time (60 s default), LLM calls (8), consecutive provider errors (3) and patch attempts (2); each stage has a share and the ledger keeps its share | `tests/unit/test_budget.py::test_a_scan_that_overruns_its_time_ends`, `test_the_llm_call_limit_ends_the_scan`, `test_three_provider_errors_in_a_row_end_the_scan`, `test_every_stage_gets_a_share_of_the_remaining_time`, `test_a_patch_attempt_never_eats_the_time_the_ledger_needs`, `test_no_further_retry_starts_when_the_time_is_too_short` |
| A provider that fails degrades the run and still closes the sandbox | `tests/unit/test_orchestrator.py::test_a_provider_that_fails_is_degraded_and_the_sandbox_closes`, `tests/unit/test_degraded.py::test_cancellation_and_ctrl_c_close_the_sandbox` |
| The public demo rate limits, 70/30 daily budgets and surge fallbacks cap total spend | W2 rows: `tests/unit/api/test_limits.py::test_the_fixture_limit_is_30_per_hour`, `test_fixture_and_custom_daily_budgets_are_split_70_30`, `test_fixture_and_custom_daily_budgets_are_tracked_independently`, `test_fixture_scans_replay_during_surge_concurrency`, `test_custom_scans_get_a_fast_429_with_cli_fallback_during_surge`, `test_custom_budget_exhaustion_returns_429_with_cli_fallback` |

**Remaining risk.** A slow provider can consume the 60-second scan budget and
end as `SCAN_TIMEOUT`; a provider's per-token pricing is not bounded by Raksa
itself, only by the call count and the operator's provider-side spend limit.

## What `PASS_NO_EXPLOIT_CONFIRMED` does not mean

`PASS_NO_EXPLOIT_CONFIRMED` (exit code 0) means that a live run started a
sandbox with fresh canary values, at least one benign request earned a stable
2xx baseline (otherwise the verdict is capped at `NEEDS_HUMAN_REVIEW`), sent
the model's attacks and their variants for the classes it could seed, and none
of the responses contained a planted canary value in plain or encoded form. It
is a statement about this run only.

It does **not** mean:

1. **That the application is secure.** The report itself says: "It does not
   prove that the app is safe. It only says that this run found nothing."
   (`raksa_core/report.py::_LIMITS`).
2. **That no vulnerability exists outside the probed surface.** Raksa targets
   self-contained FastAPI apps and four classes: IDOR, SQL injection, command
   injection and path traversal. A bug in another class, on a route the scan
   did not probe, or behind a stateful or second-order path is not covered.
3. **That the patch is verified.** On a pass, remediation and verification are
   skipped (`raksa_core/orchestrator.py::_no_exploit`). No patch was produced or
   tested.
4. **That the static findings are clean.** Recon and Bandit results can still
   be present in `static_result`. A pass only reports that no exploit was
   confirmed.
5. **That the dependency tree is safe.** Dependency existence/hallucination
   checking is a Flow 1 / MCP feature (`raksa check`,
   `raksa_check_dependencies`), not part of the gate's exploit proof.
6. **That every flagged sink was tested.** When `unresolved_sinks` is non-empty,
   the pass carries a `review_reason` such as "N flagged sink(s) were not
   attacked, so this run found nothing about them", and the report lists them.
   A pass with unresolved sinks is still not proof about those sinks.
7. **That the app behaves normally in production.** The sandbox has no network
   egress and no real external database or identity provider. Behavior that
   needs one is not observed; an app that cannot be seeded ends as
   `ERROR_DEGRADED` with `UNSEEDABLE_DYNAMIC_CHECK` instead of passing.
8. **That the run was complete if the exit code is 0 because of `--fail-open`.**
   `--fail-open` turns a degraded run into exit code 0 and prints
   `WARNING: --fail-open is set. The gate did not finish and this is NOT a pass.`
   Read the verdict, not only the exit code.
9. **That the target's source stayed private.** The source, routes, sinks,
   tenant A headers and the canary file path are sent to the configured LLM
   endpoint by design; canary values are not sent.
10. **That the sandbox is a production boundary.** It is a containment boundary
   for untrusted code, with the limits listed under T1.

The tests behind these statements are:
`tests/unit/test_orchestrator.py::test_a_target_that_leaks_nothing_passes`,
`test_a_run_without_a_baseline_never_passes`,
`tests/unit/test_baseline.py::test_zero_promoted_requests_caps_verdicts_that_claim_the_app_works`,
`tests/unit/test_report.py::test_a_scan_without_a_verdict_is_never_shown_as_a_pass`,
`test_a_verdict_of_an_unfinished_scan_carries_a_warning`,
`tests/unit/test_cli_gate.py::test_every_verdict_has_its_exit_code`,
`test_fail_open_turns_a_degraded_run_into_zero_with_a_warning`,
`test_a_real_pass_prints_no_fail_open_warning`, and
`tests/unit/test_seeding.py::test_a_partial_decision_cannot_produce_a_silent_pass`.

## Controls with no automated test

The following controls or behaviors are intentionally listed separately
because no automated test proves them:

| Control or behavior | Why it is not tested | What exists instead |
| --- | --- | --- |
| TLS between the public visitor and the API | Terminated by the hosting platform (Azure Container Apps), not by Raksa | `docs/public/self-hosting.md`; the code has no TLS listener |
| Authentication of API visitors | Deliberately absent: the demo is public and has no accounts | Scan ids are 256-bit bearer tokens; `tests/unit/api/test_scans.py::test_a_new_scan_is_queued_with_an_unguessable_id` |
| Rate-limit counters across a process restart or across several API processes | The demo runs as one process with an ephemeral ledger | Documented in `api/limits.py`; no test restarts the process and checks the counters |
| GitHub Actions workflow permissions and fork-secret separation | No test reads `.github/workflows/raksa.yml` | The workflow file and `docs/public/github-action.md`; `permissions: {}` and `contents: read` |
| Kernel or container-runtime escape | Outside the container boundary | No test; stated as remaining risk under T1 |
| Custom seccomp/AppArmor profile | Raksa ships none | Docker defaults are used; no test |
| Model obedience to prompt-injection instructions | Model behavior is not deterministic | Structural tests in `tests/unit/test_fence.py` and `tests/unit/test_sanitizer.py`; deterministic backstops in `attack_guard`, `patch_lint` and `verifier` |
| The target is never imported on the host | No dedicated assertion | The loader and recon are text/AST only; sandbox execution is covered by `tests/sandbox/test_isolation.py` |
| `RAKSA_PUBLIC_DEMO=true` is set on the deployed demo | Deployment configuration is outside the repository | Documented in `docs/public/self-hosting.md`; code refuses public demo + forced Docker |
| Fixture-picker and export routes in the default app | At this revision `api/main.py::create_app` mounts only the scan router and `/api/v1/health`; the routers are tested in isolation | `tests/unit/api/test_fixtures.py` and `tests/unit/api/test_export.py` test the routers directly |
| Browser end-to-end XSS/CSP behavior | The proof is component and header level | `web/src/panels/*.test.tsx` and `tests/unit/api/test_limits.py::test_security_headers_csp_and_no_cors` |
| Ledger tamper by someone with write access to the file, or truncation of the newest rows | The chain has no external anchor | `tests/unit/test_ledger_verify.py::test_a_changed_row_is_named`, `test_a_deleted_row_is_named`, `test_a_reordered_row_is_named`; the limit is documented in `raksa_core/ledger.py` |
| `--apply` semantic safety of a verified patch | Behavior is tested, intent is not | The report prints the diff and tells the reviewer to review before merging |

## Summary

- Raksa treats the target, its source, the LLM provider, public visitors, pull
  request authors and MCP paths as untrusted. The host kernel, Docker daemon,
  installed packages and Daytona service are trusted infrastructure.
- Every control above either names a test (unit, Docker sandbox or live
  Daytona) or is listed in the last table as not tested, with the reason.
- The sandbox, canary, redaction, prompt-fence, patch-lint and verifier
  controls are backed by offline unit tests and, where Docker or Daytona is
  needed, by the `tests/sandbox` suite.
- `PASS_NO_EXPLOIT_CONFIRMED` is a bounded statement about one run; see the
  section above for what it does not prove.
