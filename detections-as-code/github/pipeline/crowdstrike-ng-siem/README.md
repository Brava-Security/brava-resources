# Detection-as-code pipeline (CrowdStrike Falcon Next-Gen SIEM)

Keep your Next-Gen SIEM correlation rules in Git and let GitHub Actions check, deploy and verify every change before it reaches production:

```mermaid
flowchart LR
    A["Pull request<br/>Brava checks the rule file"] --> B["Merge<br/>deploy to the Dev SIEM"]
    B --> C["Brava injects test telemetry<br/>into Dev"]
    C -->|rule fired| D["Deploy to the Prod SIEM"]
    C -->|did not fire or no answer| G{"Test gate"}
    G -->|warn: the default| D
    G -->|block| E["Stop: fix the rule"]
```

| Stage | Tool | Writes to your SIEM? |
|---|---|---|
| 1. Check the rule on the pull request | [Brava CLI](https://docs.brava.security/cli/) (`brava run sweep create --file`) | No |
| 2. Deploy to Dev | Falcon API (`/correlation-rules/entities/rules/v1`) with `curl` | Yes: your deploy API client creates or updates the correlation rule |
| 3. Verify on Dev | Brava CLI (`brava run test create`) | Writes up to 20 test events to the Dev Next-Gen SIEM (see [Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/)) |
| 4. Deploy to Prod | Falcon API | Yes: your deploy API client creates or updates the correlation rule |

Brava never creates or changes rules. Deploying is done by the Falcon API with **your own** API client; Brava's API client keeps only the scopes listed in [Permissions](https://docs.brava.security/hygiene/permissions/#crowdstrike-falcon-ng-siem-logscale).

## Prerequisites

### In Brava

- Both SIEMs connected: your Dev and your Prod Next-Gen SIEM, each in its own CID (see [Connect CrowdStrike Falcon NG-SIEM](https://docs.brava.security/hygiene/integrations/connect-crowdstrike/)).
- On the **Dev** integration, **Fallback Telemetry Source** set to your Prod integration. Dev SIEMs rarely receive every data source; with this set, Brava measures data sources that have no data in Dev in Prod instead, read-only, so stage 1 doesn't fail a rule only because Dev lacks its data.
- Detection Telemetry Testing enabled on the **Dev** integration. Stage 3 needs it. Each test writes at most 20 test events to the Dev Next-Gen SIEM; they stay there for its retention period and count toward its ingestion. The Dev integration's API client needs the scopes in [Permissions → CrowdStrike Falcon NG-SIEM](https://docs.brava.security/hygiene/permissions/#crowdstrike-falcon-ng-siem-logscale), including **Correlation Rules: Read**, so Brava can read the rule it tests.
- An API key with the scopes **Hygiene — read** (`hygiene:read`) and **Hygiene — run detection sweeps and tests** (`hygiene:detections:test`). Create it in the Brava console: click your avatar (top right) > **API Keys** > **Create API Key** (requires the **admin** role). Store it as a GitHub secret, `BRAVA_API_TOKEN` (see [Store the settings in GitHub](#store-the-settings-in-github)).

### In CrowdStrike Falcon

- A **deploy API client** in each CID, one in Dev and one in Prod, that your pipeline uses to create and update rules. In the Falcon console: **Support and resources → API clients and keys → Add new API client**, with this scope only:

    | Scope | Used for |
    |---|---|
    | **Correlation Rules**: **Read** | Finding whether a rule already exists, by name, and reading its status |
    | **Correlation Rules**: **Write** | Creating a rule, updating it, and (optional) deleting it from Dev after testing |

    Copy the client ID and secret (the secret is shown only once) and the base URL. Keep this client separate from the read-only API client you created for Brava.

- For each CID: its **CID** and the **base URL** of its cloud, for example `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com` (US-2) or `https://api.eu-1.crowdstrike.com` (EU-1). The workflows accept the CID with or without the `-NN` checksum the Falcon console shows.

Check the Dev client from a terminal:

```bash
base=https://api.us-2.crowdstrike.com
token=$(curl -sS -X POST "$base/oauth2/token" --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET" | jq -r .access_token)
curl -sS "$base/correlation-rules/combined/rules/v1?limit=20" -H "Authorization: Bearer $token" | jq -r '.resources[] | "\(.rule_id // .id)  \(.status)  \(.name)"'
```

If the last command lists your Dev correlation rules (or prints nothing, without an error, in a CID that has none), the deploy client and base URL work. A `403` means the client lacks **Correlation Rules: Read**.

### Keep Dev detections away from responders

In Dev the rule runs on its schedule, as in Prod, but nobody is alerted:

- **A separate Dev CID.** The rule's detections are raised in the CID that runs it, so Dev detections never reach your Prod detections, cases or workflows. Don't let any Fusion SOAR workflow or integration that notifies responders act on detections from the Dev CID; if Dev is a Flight Control child CID, that includes workflows in the parent CID that act on child CIDs.
- **No case and no notifications.** The deploy step sets `search.outcome` to `detection` in Dev, so a match never opens a case, and removes the rule's `notifications` and `guardrail_notifications`, so the Dev rule emails or messages no one.
- **Always active.** `status` is always `active` in Dev, so Brava can test a rule that you keep `inactive` in Prod.

In Prod, the rule is deployed exactly as the file defines it.

## Repository layout

One YAML file per rule:

```text
rules/
  encoded_powershell_command.yml
  new_local_admin_account.yml
```

`rules/encoded_powershell_command.yml`:

```yaml
name: Encoded PowerShell command
description: >-
  Detects PowerShell started with an encoded command (-EncodedCommand or -enc),
  a common way to hide a malicious script from command-line logging.
severity: 70
status: active
search:
  filter: |
    #event_simpleName=ProcessRollup2 event_platform=Win
    | FileName=/^(powershell|pwsh)\.exe$/i
    | CommandLine=/\s-(e|ec|enc|encodedcommand)\s/i
  lookback: 1h15m
  trigger_mode: verbose
  outcome: detection
operation:
  schedule:
    definition: "@every 1h0m"
mitre_attack:
  - tactic_id: TA0002
    technique_id: T1059.001
  - tactic_id: TA0005
    technique_id: T1027
```

The fields are those of the Falcon correlation rules API:

| Field | Required | Value |
|---|---|---|
| `name` | Yes | The rule's name. The pipeline finds the deployed rule by it. |
| `description` | No | What attack the rule catches. Brava plans its test from the name and description, so say which attack it is. |
| `severity` | Yes | `10` (informational), `30` (low), `50` (medium), `70` (high) or `90` (critical) |
| `status` | Yes | `active` or `inactive` in Prod. Dev is always `active`. |
| `search.filter` | Yes | The rule's query, in CrowdStrike Query Language (CQL) |
| `search.lookback` | Yes | How far back each run searches, as a duration such as `1h15m`. At least the schedule's interval. |
| `search.trigger_mode` | Yes | `verbose` (one detection per result) or `summary` (one detection for all results of a run) |
| `search.outcome` | Yes | `detection`, or `case` to also open a case in Prod. Dev always uses `detection`. |
| `search.use_ingest_time` | No | `true` to search by the time CrowdStrike ingested the event instead of the event's own time |
| `operation.schedule.definition` | Yes | How often the rule runs, such as `@every 1h0m`. The shortest interval is 5 minutes. |
| `mitre_attack` | No | MITRE ATT&CK mappings: a list of `tactic_id` and `technique_id` |
| `notifications`, `guardrail_notifications` | No | Prod only, in the API's shape (`type`, `config`). The deploy step sets each `config.cid` to the Prod CID. |

The pipeline finds the deployed rule by its exact `name` in each CID, so you don't need to track rule IDs; Dev and Prod give the same rule different IDs. Each rule has an edit-stable `rule_id` and a version `id` that changes on every edit; the pipeline always uses `rule_id`. If a name matches more than one rule in a CID, the deploy step stops before changing that rule and lists the matching rule IDs.

## Stage 1: check the rule on the pull request

For each new or changed rule file, run Brava's checks on the file. Nothing is uploaded or changed in the SIEM:

```bash
id=$(brava run sweep create --siem "NG-SIEM Dev" --file rules/encoded_powershell_command.yml --json | jq -er .id)
brava run sweep watch "$id" --fail-on high
```

- The same command works for new and changed rules.
- Findings at or above `--fail-on` fail the run (exit `2`).
- The output says the run checked undeployed rule text, and the Brava console is not updated, because the rule is not deployed yet.

## Stage 2: deploy to Dev

After the pull request is merged, the workflow gets an OAuth2 token for the Dev deploy client and creates the rule in the Dev CID, or updates the existing rule in place:

```bash
token=$(curl -sS --fail-with-body -X POST "$FALCON_BASE_URL/oauth2/token" \
  --data-urlencode "client_id=$FALCON_CLIENT_ID" --data-urlencode "client_secret=$FALCON_CLIENT_SECRET" | jq -er .access_token)
falcon() { curl -sS --fail-with-body -X "$1" "$FALCON_BASE_URL$2" -H "Authorization: Bearer $token" -H "Content-Type: application/json" "${@:3}"; }

# Find the rule by name (the workflow pages through every rule).
falcon GET "/correlation-rules/combined/rules/v1?limit=100&offset=0" \
  | jq -r --arg n "Encoded PowerShell command" '.resources[] | select(.name == $n and .status != "deleting") | .rule_id // .id'

# No match: create it. The body is the file as JSON, plus customer_id, template_id "" and search.execution_mode "scheduled".
falcon POST /correlation-rules/entities/rules/v1 --data "$body" | jq -er '.resources[0] | .rule_id // .id'

# One match: update it. The body is a list with the file as JSON plus the rule's id.
falcon PATCH /correlation-rules/entities/rules/v1 --data "[$body_with_id]"

# Wait while the rule's status is creating or updating.
falcon GET "/correlation-rules/entities/rules/v1?ids=$rule_id" | jq -r '.resources[0].status'
```

In Dev the body has `status` `active`, `search.outcome` `detection` and no notifications (see [Keep Dev detections away from responders](#keep-dev-detections-away-from-responders)). Each deployment also sets the rule's `comment` to the repository and commit it came from.

A new or changed rule is `creating` or `updating` for a while, and CrowdStrike refuses changes to it until then. The workflow waits for that, up to 45 minutes per rule, before it changes the rule again or tests it. Tokens last 30 minutes; the workflow gets a new one after 25.

If the name matches more than one rule, nothing is changed and the step fails, listing the matching rule IDs. Delete or rename the extra rules.

## Stage 3: verify on Dev

Ask Brava to inject telemetry that should trigger the rule, and wait for the verdict. `--rule` takes the `rule_id` from stage 2:

```bash
id=$(brava run test create --siem "NG-SIEM Dev" --rule "$rule_id" --json | jq -er .id)
brava run test watch "$id" --fail-on high
```

What happens next depends on the **test gate**, `BRAVA_TEST_GATE` (see [Store the settings in GitHub](#store-the-settings-in-github)):

| Exit code | Meaning | `warn` (default) | `block` |
|---|---|---|---|
| `0` | The rule fired and no finding reached `--fail-on` | Promote to Prod | Promote to Prod |
| `2` | The rule did not fire, a check failed, or a finding reached `--fail-on` | Promote to Prod, with a warning | Stop and fix the rule |
| `4` | No answer: inconclusive, or the rule isn't driven by telemetry | Promote to Prod, with a warning | Stop, or review and promote manually |
| `1` / `3` | Request error, or the local wait timed out | Promote to Prod, with a warning | Re-run |

Start with `warn`. Every rule is still tested and every result is reported on the workflow run, but a test that didn't pass doesn't hold back Prod. Stage 1 still blocks: a rule with a High finding never gets this far. Once the test results match what you expect for your rules, switch to `block`, so a rule reaches Prod only after it fired in Dev.

Only one test runs per SIEM at a time; `create` waits for a free slot (up to `--timeout`, default 45 minutes). Verdicts and inconclusive reasons are explained in [Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/#verdict-states); exit codes in [Brava CLI](https://docs.brava.security/cli/#exit-codes).

## Stage 4: deploy to Prod

After stage 3, unless the test gate stopped the rule, the workflow runs the stage 2 calls against the Prod CID with the Prod deploy client, this time with the file as written: its `status`, its `search.outcome`, and its notifications, each sent to the Prod CID. When the file's `status` is `inactive`, the update is sent in two requests, the schedule after the status, because the API refuses both in one request.

To require a person's approval before Prod, the `prod` job uses a GitHub environment, `ngsiem-prod`, that you can protect.

## Store the settings in GitHub

The workflows read credentials from GitHub **secrets** and CID settings from GitHub **variables**. Add them under your repository's **Settings → Secrets and variables → Actions**, or at the organization level to share them across repositories.

| Name | Type | Value |
|---|---|---|
| `BRAVA_API_TOKEN` | Secret | Your Brava API key (see [In Brava](#in-brava)) |
| `FALCON_DEV_CLIENT_ID`, `FALCON_DEV_CLIENT_SECRET` | Secrets | The Dev deploy API client's ID and secret |
| `FALCON_PROD_CLIENT_ID`, `FALCON_PROD_CLIENT_SECRET` | Secrets | The Prod deploy API client's ID and secret |
| `FALCON_DEV_BASE_URL`, `FALCON_DEV_CID` | Variables | The Dev CID's base URL (for example `https://api.us-2.crowdstrike.com`) and CID |
| `FALCON_PROD_BASE_URL`, `FALCON_PROD_CID` | Variables | The same for Prod |
| `BRAVA_TEST_GATE` | Variable | Optional. `warn` (the default when unset) or `block`; see [Stage 3](#stage-3-verify-on-dev) |

GitHub stores secrets encrypted and masks them in job logs; variables are shown in plain text. Pull requests opened from a fork don't receive secrets, so open rule changes from branches in the same repository. See GitHub's [Using secrets in GitHub Actions](https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions).

## Files

| File | What it is |
|---|---|
| [`detections-pr.yml`](detections-pr.yml) | Stage 1: on pull requests, check every new or changed rule file with Brava. Nothing is uploaded to the SIEM. |
| [`detections-deploy.yml`](detections-deploy.yml) | Stages 2 to 4: on merge, deploy changed rules to Dev with the Falcon API, test them with Brava's injected telemetry, then deploy them to Prod. |
| [`detections-test.yml`](detections-test.yml) | If you already have a deploy workflow and can't change it: test the rules it deployed after it finishes. Reports only; it can't hold back Prod. |
| [`snippets/brava-test-job.yml`](snippets/brava-test-job.yml) | If you already have a deploy workflow: a `brava-test` job to add between your Dev and Prod jobs. Not a complete workflow. |
| [`snippets/dev-cleanup-after-test.sh`](snippets/dev-cleanup-after-test.sh) | Optional: delete each rule from Dev right after its test. Paste into the `dev` job's loop in `detections-deploy.yml`. |
| [`snippets/dev-cleanup-job.yml`](snippets/dev-cleanup-job.yml) | Optional: delete the tested rules from Dev once they are in Prod. Add under `jobs:` in `detections-deploy.yml`. |

## Using them

1. Copy the workflows you need into your repository's `.github/workflows/` folder, next to any workflows you already have; GitHub doesn't read subfolders of it.
2. Change:
    - **SIEM name**: `NG-SIEM Dev` is an example. Replace it with your Dev SIEM's name or ID from `brava siems list`, in `BRAVA_SIEM` in the pull-request workflow and in `brava run test create --siem` in the deploy workflow.
    - **Rule folder**: the workflows expect your rules in `rules/` at the root of the repository. Change `rules/` in the `paths:` filter of each workflow and in each `git diff` command. Subfolders are included: `**` in `paths:` and `*` in `git diff` both match files in subfolders, so `detection_rules/**.yml` and `detection_rules/*.yml` also cover `detection_rules/team_a/x.yml`. If your rule files end in `.yaml`, change the extension in the same places.
    - **Moved rule files**: `git diff` reports a moved file as a rename, and `--diff-filter=AM` skips renames, so a rule moved to another folder is neither checked nor deployed. If you move rules between folders, add `--no-renames` to the `git diff` commands.
    - **Branch**: `main` in the deploy workflow's `branches:`, if your default branch has another name.
    - **Prod approval**: the `prod` job runs in the `ngsiem-prod` environment. GitHub creates the environment on first use with no protection; to have a person approve each Prod deployment, add required reviewers to it under **Settings → Environments**.
    - **Rule names**: the pipeline identifies a rule by its `name`, so names must be unique across all your folders. Two files with the same name deploy over the same correlation rule.
3. Add the secrets and variables listed under [Store the settings in GitHub](#store-the-settings-in-github).

Every changed rule is tested before the `dev` job finishes, and the job summary lists each rule's result. With `BRAVA_TEST_GATE` set to `warn` (the default), rules whose test didn't pass get a warning on the workflow run and still go to Prod. With `block`, the `dev` job fails if any rule's test didn't pass, and nothing from that run is deployed to Prod; rules that passed are already live in Dev, so fix the failing rule in a new pull request. Either way, a rule that can't be deployed to Dev stops the job at once.

### Delete the rule from Dev after testing (optional)

As written, a tested rule stays in Dev, active, and the next change to it updates it in place. To keep Dev free of pipeline rules, delete each rule after Brava's test has finished:

- **Right after stage 3**: paste [`snippets/dev-cleanup-after-test.sh`](snippets/dev-cleanup-after-test.sh) inside the loop of the deploy workflow's `dev` job, after the `case` … `esac` block. It keeps the rule when the local wait timed out (exit `3`), because the test is still running.
- **Once it is in Prod**: add [`snippets/dev-cleanup-job.yml`](snippets/dev-cleanup-job.yml) under `jobs:`. It runs after the `prod` job succeeds and deletes the same rules from Dev, found by name. If the `dev` job blocked the run, or Prod failed or wasn't approved, it doesn't run and the rules stay in Dev.

Both call `DELETE /correlation-rules/entities/rules/v1?ids=<rule_id>`, which removes the rule and all its versions; the test result stays in Brava. The next change to the rule creates it in Dev again, with a new rule ID.

### Add Brava's injection test to a deploy workflow you already have

If you already deploy rules to your Dev SIEM with your own workflow, you don't need `detections-deploy.yml`: add stage 3 to what you have.

- **Option 1: a job in your existing workflow (recommended).** Add the `brava-test` job from [`snippets/brava-test-job.yml`](snippets/brava-test-job.yml) after your Dev upload job. Your upload job exports the deployed rules' `rule_id` values, separated by spaces, as a job output; if your Prod deployment is a job in the same workflow, make it wait for `brava-test`. With `warn`, the `brava-test` job always succeeds and your Prod job runs; with `block`, a test that didn't pass fails the job and your Prod job is skipped. Replace `deploy-dev`, `deploy-prod` and `NG-SIEM Dev` with your own names.
- **Option 2: a separate workflow that runs after your deploy workflow.** Use [`detections-test.yml`](detections-test.yml) if you can't change your existing workflow. It starts when your deploy workflow finishes successfully, works out which rule files that run changed, and tests those rules by name, so each name must belong to exactly one rule in the Dev CID. It only reports: it can't hold back a Prod deployment. Set `workflows:` to the `name:` of your deploy workflow; GitHub only starts it from the copy on your default branch. It compares the commit the deploy workflow ran on with its first parent, so if you push several commits at once, only the last one is checked.

`--rule` accepts a rule ID or an exact rule name. IDs are safer: a name shared by several rules in the SIEM makes the test exit `1` (shown as "could not run").

## Notes

- **Deleted rule files** are not handled above: removing a rule from Git leaves it in Next-Gen SIEM. Deactivate or delete it in the Falcon console, or extend the pipeline.
- **Rules edited in the Falcon console** are overwritten by the next deployment from Git, including their notifications and MITRE ATT&CK mappings. Make changes in Git.
- **Installing the CLIs**: the workflows set up Python with `actions/setup-python`, because `pip install` into the runner's own Python on `ubuntu-latest` fails with `externally-managed-environment`. They pin `brava-cli` so a new release doesn't change your pipeline until you change the pin; `curl`, `jq` and `yq` come with the `ubuntu-latest` runner. `brava doctor` fails the job early, with a clear reason, if the Brava API key or URL isn't set up right.
- **Test events** written in stage 3 stay in the Dev Next-Gen SIEM for its retention period and count toward its ingestion; Brava writes at most 20 per test.
- **The Falcon API** is maintained by CrowdStrike. If a call changes, CrowdStrike's [Correlation Rules API reference](https://developer.crowdstrike.com/api-reference/collections/correlation-rules/) and [OAuth2 reference](https://developer.crowdstrike.com/api-reference/collections/oauth2/) are the reference.
