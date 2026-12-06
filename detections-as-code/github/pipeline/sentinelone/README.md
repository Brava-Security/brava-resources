# Detection-as-code pipeline (SentinelOne Singularity AI SIEM)

Keep your SentinelOne scheduled (PowerQuery) custom detection rules in Git and let a GitHub Actions pipeline check,
deploy and verify every change before it reaches production:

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
| 2. Deploy to Dev | SentinelOne Management API (`curl`) | Yes: your deploy Service User creates or updates the rule |
| 3. Verify on Dev | Brava CLI (`brava run test create`) | Sends up to 20 test events to the Dev Data Lake (see [Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/)) |
| 4. Deploy to Prod | SentinelOne Management API (`curl`) | Yes: your deploy Service User creates or updates the rule |

Brava never creates or changes rules in this pipeline. Deploying is done by the workflows with **your own**
SentinelOne Service User; Brava's Service User stays read-only.

## Prerequisites

### In Brava

- Both SIEMs connected: your Dev and your Prod SentinelOne Accounts (see
  [Connect SentinelOne](https://docs.brava.security/hygiene/integrations/connect-sentinelone/)). Their names in Brava,
  from `brava siems list`, are what the workflows pass to `--siem`; `SentinelOne Dev` and `SentinelOne Prod` are
  examples.
- On the **Dev** integration, **Fallback Telemetry Source** set to your Prod integration. Dev SIEMs rarely receive
  every log source; with this set, Brava measures data sources that have no data in Dev in Prod instead, read-only,
  so stage 1 doesn't fail a rule only because Dev lacks its data.
- Detection Telemetry Testing enabled on the **Dev** SIEM: an **Ingest URL** and a Data Lake **Log Write** key on the
  Dev integration, the key created at the same Account as Brava's Service User (see
  [Connect SentinelOne → Create a Log Write Key for Detection Tests](https://docs.brava.security/hygiene/integrations/connect-sentinelone/#4-optional-create-a-log-write-key-for-detection-tests)
  and [Permissions → SentinelOne](https://docs.brava.security/hygiene/permissions/#sentinelone-singularity-ai-siem)).
  Brava's role also needs **Unified Alerts** View: scheduled rule alerts appear only there, and Brava reads them to
  see whether the rule fired. Stage 3 needs both.
- An API key with the scopes **Hygiene — read** (`hygiene:read`) and **Hygiene — run detection sweeps and tests**
  (`hygiene:detections:test`). Create it in the Brava console: click your avatar (top right) > **API Keys** >
  **Create API Key** (requires the **admin** role). Store it as the GitHub secret `BRAVA_API_TOKEN` (see
  [Store the settings in GitHub](#store-the-settings-in-github)).

### In SentinelOne

- A **deploy Service User** in each Account the pipeline deploys to (Dev and Prod), used only by the workflows.
  Keep it separate from the read-only Service User you created for Brava.
  1. Under **Policy & Settings → User Management → Roles** (on older consoles, **Settings → Users → Roles**), create a
     role, for example `Detection Pipeline`, with only these permissions:

     | Permission | Used for |
     |---|---|
     | **STAR Custom Rules** (Custom Rules): **View** | Finding whether a rule already exists, by name, and reading its status |
     | **STAR Custom Rules** (Custom Rules): **Manage** | Creating, updating, enabling and (optionally) deleting the rules |

  2. Under **Service Users**, create a Service User with access level **Account**, the Account you deploy to, and that
     role. Choose a long expiration date: SentinelOne tokens can't be extended, so rotate the GitHub secret before
     the token expires. Copy the API token; it is shown only once.
- **Scheduled Detections** turned on for each Account, usually under **Settings → Account → Detection / SDL Add-Ons
  → Scheduled Detections** (the path can differ between console versions). Otherwise SentinelOne refuses to create
  the rule and the deploy step fails.
- For each Account: the **Console URL** (`https://<tenant>.sentinelone.net`) and the **Account ID** (select the
  Account in the scope selector, then **Sentinels → Account Info**).

To check a deploy token, list a few rules in its Account:

```bash
curl -sS --fail-with-body -G "$S1_URL/web/api/v2.1/cloud-detection/rules" -H "Authorization: ApiToken $S1_TOKEN" --data-urlencode "accountIds=$ACCOUNT_ID" --data-urlencode isLegacy=false --data-urlencode includeScheduledRules=true --data-urlencode limit=5 | jq -r '.data[] | "\(.id) \(.status) \(.name)"'
```

If it prints rules, or nothing and no error, the token, URL and Account ID work.

## Repository layout

One YAML file per rule, in `rules/`:

```text
rules/
  powershell_download_cradle.yml
  okta_new_api_token_created.yml
```

`rules/powershell_download_cradle.yml`:

```yaml
name: PowerShell download cradle
description: >-
  PowerShell started with a command line that downloads content from the internet.
  Confirm the script source with the endpoint's owner.
severity: High               # Low, Medium, High or Critical
runIntervalMinutes: 15       # how often the rule runs
lookbackWindowMinutes: 60    # how far back each run searches
coolOffMinutes: 60           # optional: suppress repeat alerts for this long after one fires
query: |
  dataSource.name = 'SentinelOne' event.type = 'Process Creation'
    tgt.process.name in:anycase ('powershell.exe', 'pwsh.exe')
    tgt.process.cmdline contains:anycase ('DownloadString', 'DownloadFile', 'Invoke-WebRequest')
  | group executions = count() by endpoint.name, tgt.process.cmdline
```

| Field | Sent to SentinelOne as |
|---|---|
| `name` | `name`. Identifies the rule (see below) |
| `description` | `description`. Every alert the rule raises carries it |
| `severity` | `severity`: `Low`, `Medium`, `High` or `Critical` |
| `query` | `scheduledParams.query`: a PowerQuery with a `\| group` stage |
| `runIntervalMinutes`, `lookbackWindowMinutes` | `scheduledParams.runIntervalMinutes`, `scheduledParams.lookbackWindowMinutes` |
| `coolOffMinutes` | `coolOffSettings.renotifyMinutes`, when set: a multiple of `runIntervalMinutes`, at most 1440 |

The workflows add the fixed fields of a scheduled rule: `queryType: scheduled`, `queryLang: "2.0"`,
`expirationMode: Permanent`, `alertPerRow: false`, and response actions unset (`treatAsThreat: UNDEFINED`,
`networkQuarantine: false`). SentinelOne's limits for scheduled rules apply: the lookback is at most 96 runs, and a
longer lookback needs a longer run interval (at least 5 minutes from a 1-hour lookback, 15 minutes from 6 hours,
60 minutes from 7 days). In the query, filter on `dataSource.name` and don't use `dataset`, `now()`, `nolimit` or
`querystart()` before the first `| group`.

The `name` identifies the rule. The pipeline finds the deployed rule by that name in each Account, so you don't need
to track rule IDs; Dev and Prod give the same rule different IDs. Names can't contain commas (SentinelOne's name
search reads them as separators). If a name matches more than one rule in an Account, the deploy step stops before
uploading that rule and lists the matching IDs.

## Stage 1: check the rule on the pull request

For each new or changed rule file, run Brava's checks on the file. Nothing is uploaded or changed in SentinelOne:

```bash
id=$(brava run sweep create --siem "SentinelOne Dev" --file rules/powershell_download_cradle.yml --json | jq -er .id)
brava run sweep watch "$id" --fail-on high
```

- The same command works for new and changed rules: Brava treats live rules with the same name as earlier versions
  of the rule, not as duplicates.
- Findings at or above `--fail-on` fail the run (exit `2`). The output says the run checked undeployed rule text, and
  the Brava console is not updated, because the rule is not deployed yet.

## Stage 2: deploy to Dev

After the pull request is merged, the `dev` job finds the rule by name, then creates it or updates it in place, and
enables it. The calls, as `detections-deploy.yml` makes them:

```bash
api="$S1_URL/web/api/v2.1/cloud-detection/rules"
auth="Authorization: ApiToken $S1_TOKEN"

# Find: the API filters by substring, so keep exact-name matches.
# Without isLegacy=false and includeScheduledRules=true the list leaves scheduled rules out.
curl -sS --fail-with-body -G "$api" -H "$auth" --data-urlencode "accountIds=$ACCOUNT_ID" \
  --data-urlencode isLegacy=false --data-urlencode includeScheduledRules=true --data-urlencode limit=1000 \
  --data-urlencode "name__contains=$name" | jq -r --arg n "$name" '.data[] | select(.name == $n) | .id'

# Create, or update the rule found. $body is {"data": {...the rule...}, "filter": {"accountIds": ["<account id>"]}}.
curl -sS --fail-with-body -X POST "$api" -H "$auth" -H "Content-Type: application/json" -d "$body" | jq -r .data.id
curl -sS --fail-with-body -X PUT "$api/$rule_id" -H "$auth" -H "Content-Type: application/json" -d "$body"

# Enable: SentinelOne can store a new rule as Draft whatever status it was sent with.
curl -sS --fail-with-body -X PUT "$api/enable" -H "$auth" -H "Content-Type: application/json" \
  -d "{\"filter\": {\"ids\": [\"$rule_id\"]}}"
```

If the name matches more than one rule, nothing is uploaded and the step fails, listing the matching rule IDs. Delete
or rename the extra rules.

In Dev, the rule is on and takes no response actions, so Brava's test events can make it fire without anything
happening to an endpoint. SentinelOne has no per-rule switch that keeps an active rule from raising alerts, so its
alerts still appear in the Dev Account's **Unified Alerts**. Keep them away from responders:

- The workflow adds *Deployed to Dev by the detection-as-code pipeline for testing. No response needed.* to the rule's
  description in Dev. Every alert carries the rule's description, so whoever sees one knows it is a test.
- Keep the Dev Account out of what pages your responders: in its notification settings (**Settings → Notifications**),
  send custom rule alerts to no one, or only to the pipeline's owners, and leave it out of the scope of any automation
  that acts on alerts.

SentinelOne activates a new or updated scheduled rule within about an hour (status **Activating**, then **Active**).
The `dev` job deploys every changed rule first, then waits until each is **Active** (up to `S1_ACTIVE_WAIT_MINUTES`,
75 by default) before testing it, so Brava's test events reach a rule that is running.

## Stage 3: verify on Dev

Ask Brava to inject telemetry that should trigger the rule, and wait for the verdict. `--rule` is the custom rule ID:

```bash
id=$(brava run test create --siem "SentinelOne Dev" --rule "$rule_id" --json | jq -er .id)
brava run test watch "$id" --fail-on high
```

What happens next depends on the **test gate**, `BRAVA_TEST_GATE` (see
[Store the settings in GitHub](#store-the-settings-in-github)):

| Exit code | Meaning | `warn` (default) | `block` |
|---|---|---|---|
| `0` | The rule fired and no finding reached `--fail-on` | Promote to Prod | Promote to Prod |
| `2` | The rule did not fire, a check failed, or a finding reached `--fail-on` | Promote to Prod, with a warning | Stop and fix the rule |
| `4` | No answer: inconclusive, or the rule isn't driven by telemetry | Promote to Prod, with a warning | Stop, or review and promote manually |
| `1` / `3` | Request error, or the local wait timed out (including a rule still activating) | Promote to Prod, with a warning | Re-run |

Start with `warn`. Every rule is still tested and every result is reported on the workflow run, but a test that
didn't pass doesn't hold back Prod. Stage 1 still blocks: a rule with a High finding never gets this far. Once the
test results match what you expect for your rules, switch to `block`, so a rule reaches Prod only after it fired in
Dev.

Only one test runs per SIEM at a time; `create` waits for a free slot (up to `--timeout`, default 45 minutes).
`watch` waits up to 45 minutes; a rule runs every `runIntervalMinutes`, so for rules that run less often than every
30 minutes, add `--timeout` with a longer wait to `watch`. Verdicts are explained in
[Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/#verdict-states), exit codes in
[Brava CLI → Exit codes](https://docs.brava.security/cli/#exit-codes).

## Stage 4: deploy to Prod

After stage 3, unless the test gate stopped the rule, the `prod` job runs the stage 2 calls against the Prod Account
(Prod URL, token and Account ID), with the description exactly as in the file. The rule raises alerts with the
severity and cool-off the file defines, through your Prod notification settings.

The `prod` job uses the protected GitHub environment `sentinelone-prod`: to have a person approve each Prod
deployment, add required reviewers to it under **Settings → Environments**.

## Store the settings in GitHub

The workflows read credentials from GitHub **secrets** and Account settings from GitHub **variables**. Add them under
your repository's **Settings → Secrets and variables → Actions**, or at the organization level to share them across
repositories.

| Name | Type | Value |
|---|---|---|
| `BRAVA_API_TOKEN` | Secret | Your Brava API key (see [In Brava](#in-brava)) |
| `S1_DEV_TOKEN` | Secret | The API token of the Dev deploy Service User |
| `S1_PROD_TOKEN` | Secret | The API token of the Prod deploy Service User |
| `S1_DEV_URL`, `S1_DEV_ACCOUNT_ID` | Variables | Your Dev console URL (`https://<tenant>.sentinelone.net`) and Account ID |
| `S1_PROD_URL`, `S1_PROD_ACCOUNT_ID` | Variables | The same for Prod |
| `BRAVA_TEST_GATE` | Variable | Optional. `warn` (the default when unset) or `block`; see [Stage 3](#stage-3-verify-on-dev) |

GitHub stores secrets encrypted and masks them in job logs; variables are shown in plain text. Pull requests opened
from a fork don't receive secrets, so open rule changes from branches in the same repository. See GitHub's
[Using secrets in GitHub Actions](https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions).

## Files

| File | What it is |
|---|---|
| [`detections-pr.yml`](detections-pr.yml) | Stage 1: on pull requests, check every new or changed rule file with Brava. Nothing is uploaded to the SIEM. |
| [`detections-deploy.yml`](detections-deploy.yml) | Stages 2 to 4: on merge, deploy changed rules to Dev with the SentinelOne Management API, test them with Brava's injected telemetry, then deploy them to Prod. |
| [`detections-test.yml`](detections-test.yml) | If you already have a deploy workflow and can't change it: test the rules it deployed after it finishes. Reports only; it can't hold back Prod. |
| [`snippets/brava-test-job.yml`](snippets/brava-test-job.yml) | If you already have a deploy workflow: a `brava-test` job to add between your Dev and Prod jobs. Not a complete workflow. |
| [`snippets/dev-cleanup-after-test.sh`](snippets/dev-cleanup-after-test.sh) | Optional: delete each rule from Dev right after its test. Paste into the second loop of the `dev` job in `detections-deploy.yml`. |
| [`snippets/dev-cleanup-job.yml`](snippets/dev-cleanup-job.yml) | Optional: delete the tested rules from Dev once they are in Prod. Add under `jobs:` in `detections-deploy.yml`. |

## Using them

1. Copy the workflows you need into your repository's `.github/workflows/` folder, next to any workflows you already
   have; GitHub doesn't read subfolders of it.
2. Change:
   - **SIEM name**: `SentinelOne Dev` is an example. Replace it with your Dev SIEM's name or ID from
     `brava siems list`: in `BRAVA_SIEM` in `detections-pr.yml`, `detections-test.yml` and `brava-test-job.yml`, and
     in `brava run test create --siem` in `detections-deploy.yml`.
   - **Rule folder**: the workflows expect your rules in `rules/` at the root of the repository. Change `rules/` in
     the `paths:` filter of each workflow and in each `git diff` command. `**` in `paths:` and `*` in `git diff` both
     match files in subfolders. If your rule files end in `.yaml`, change the extension in the same places.
   - **Moved rule files**: `git diff` reports a moved file as a rename, and `--diff-filter=AM` skips renames, so a
     rule moved to another folder is neither checked nor deployed. If you move rules between folders, add
     `--no-renames` to the `git diff` commands.
   - **Branch**: `main` in the deploy workflow's `branches:`, if your default branch has another name.
   - **Site scope**: the workflows create rules at the Account. To deploy to one Site instead, use a Site-scoped
     deploy Service User, set the `*_ACCOUNT_ID` variables to the Site ID, and replace `accountIds` with `siteIds`
     in the workflows.
   - **Rule names**: rules are found by `name`, so names must be unique across all your folders. Two files with the
     same name deploy over the same SentinelOne rule.
3. Add the secrets and variables listed under [Store the settings in GitHub](#store-the-settings-in-github).
4. Optional: in the `sentinelone-prod` environment, add required reviewers (see [Stage 4](#stage-4-deploy-to-prod)).

For the optional Dev cleanup: with `dev-cleanup-after-test.sh`, a rule whose test exited `3` (still activating, or
still running when the local wait ended) is kept. `dev-cleanup-job.yml` runs only after the `prod` job succeeds; if
the `dev` job blocked the run, or Prod failed or wasn't approved, the rules stay in Dev. SentinelOne only disables a
rule that is still activating when it is deleted, so the job repeats the delete for any rule still listed. Deleting
needs the same **STAR Custom Rules: Manage** permission; the next change to a rule creates it in Dev again, with a
new rule ID.

For `detections-test.yml` and `snippets/brava-test-job.yml`: they wait for the rules to be **Active** in Dev, with
the Dev deploy token, before testing. `detections-test.yml` tests rules by name, so each name must belong to exactly
one rule in the Dev Account, and GitHub only starts it from the copy on your default branch. In `brava-test-job.yml`,
your Dev upload job exports the custom rule IDs it deployed.

## Notes

- **Deleted rule files** are not handled: removing a rule file from Git leaves the rule in SentinelOne. Disable or
  delete it in SentinelOne (`PUT /web/api/v2.1/cloud-detection/rules/disable` or `DELETE
  /web/api/v2.1/cloud-detection/rules` with `{"filter": {"ids": ["<rule id>"]}}`), or extend the pipeline.
- **Rules edited in the SentinelOne console** are overwritten by the next deployment from Git. Make changes in Git.
- **Rules managed by SentinelOne's own Detection as Code** can't be changed through the Management API. Manage each
  rule from one repository and one pipeline.
- **Every update restarts activation**: SentinelOne puts an updated scheduled rule back into **Activating** for up
  to an hour, so deploy a rule when it changes, not on every run.
- **Installing the tools**: the workflows set up Python with `actions/setup-python`, because `pip install` into the
  runner's own Python on `ubuntu-latest` fails with `externally-managed-environment`, and pin `brava-cli` so a new
  release doesn't change your pipeline until you change the pin. `curl`, `jq` and `yq` come with `ubuntu-latest`.
  `brava doctor` fails the job early, with a clear reason, if the Brava API key or URL isn't set up right.
- **Test events** sent in stage 3 stay in the Dev Data Lake for its retention period and count toward its ingestion
  volume; Brava sends at most 20 per test. Each carries a `brava_run_id` field: exclude them from dashboards and
  other rules with `!(brava_run_id = *)`. Other Dev rules that match them may fire too.
- **SentinelOne's Management API** is documented in your console under **Help → API Doc**
  (`https://<tenant>.sentinelone.net/api-doc/`), section **Custom Detection Rule**. SentinelOne also publishes the
  same reference in its [ai-siem repository](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/mgmt-console-api/references/tags/Custom_Detection_Rule.md).
  If an endpoint changes, SentinelOne's documentation is the reference.

## See also

- [Brava CLI](https://docs.brava.security/cli/): every Brava command, option and exit code
- [Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/): how stage 3 works, and its verdicts
- [Connect SentinelOne](https://docs.brava.security/hygiene/integrations/connect-sentinelone/): connecting your SIEMs and the Log Write key
- [Permissions → SentinelOne](https://docs.brava.security/hygiene/permissions/#sentinelone-singularity-ai-siem): what Brava's read-only Service User needs
