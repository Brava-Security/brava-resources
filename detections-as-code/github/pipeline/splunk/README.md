# Detection-as-code pipeline (Splunk)

Keep your Splunk detections in Git as one YAML file per rule, and let a GitHub Actions pipeline check, deploy and verify
every change before it reaches production. Works with Splunk Enterprise and Splunk Cloud Platform, including Splunk
Enterprise Security (ES) correlation searches.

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
| 2. Deploy to Dev | Splunk's REST API with `curl` (`POST …/saved/searches`) | Yes: your deploy account creates or updates the saved search |
| 3. Verify on Dev | Brava CLI (`brava run test create`) | Sends a few test events over HEC to the dedicated test index in Dev (see [Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/)) |
| 4. Deploy to Prod | Splunk's REST API with `curl` | Yes: your deploy account creates or updates the saved search |

Brava never creates or changes your detections. Deploying is done by the workflow with **your own** Splunk deploy
account and token; Brava's Splunk account stays read-only.

## Prerequisites

### In Brava

- Both SIEMs connected: your Dev and your Prod Splunk deployments (see
  [Connect Splunk](https://docs.brava.security/hygiene/integrations/connect-splunk/)).
- On the **Dev** integration, **Fallback Telemetry Source** set to your Prod integration. Dev SIEMs rarely receive every
  log source; with this set, Brava measures sources that have no data in Dev in Prod instead, read-only, so stage 1
  doesn't fail a rule only because Dev lacks its data.
- Detection Telemetry Testing enabled on the **Dev** SIEM. Stage 3 needs it. On Splunk this is a dedicated test index
  (for example `brava_detection_test`, with a short retention) and an HTTP Event Collector (HEC) token whose only
  allowed index is that test index, both added to the Dev integration's HEC settings. See
  [Connect Splunk → Enable detection tests in a test index](https://docs.brava.security/hygiene/integrations/connect-splunk/#6-optional-enable-detection-tests-in-a-test-index)
  and [Permissions → Detection tests in a test index](https://docs.brava.security/hygiene/permissions/#optional-detection-tests-in-a-test-index).
- An API key with the scopes **Hygiene — read** (`hygiene:read`) and **Hygiene — run detection sweeps and tests**
  (`hygiene:detections:test`). Create it in the Brava console: click your avatar (top right) > **API Keys** >
  **Create API Key** (requires the **admin** role). Store it as the GitHub secret `BRAVA_API_TOKEN` (see
  [Store the settings in GitHub](#store-the-settings-in-github)).

### In Splunk

- A **deploy service account** that your pipeline uses to create and update saved searches, in Dev and in Prod. Give it
  its own role (for example `detections_deploy`, cloned from the built-in `user` role) with:

    | Permission | Used for |
    |---|---|
    | `schedule_search` capability | Creating and changing scheduled searches |
    | `edit_correlationsearches` capability (Enterprise Security only) | Creating and editing correlation searches (**Edit Correlation Searches**). Grant just this capability; there's no need to inherit `ess_analyst` or `ess_admin` |
    | **Write** on the app new rules go to (`SPLUNK_APP`, default `search`) | Creating rules: **Apps → Manage Apps →** the app **→ Permissions** |
    | **Write** on any other app that already holds a rule the pipeline deploys | Updating that rule where it lives. A rule whose permissions were changed by hand needs the role added on the rule itself |
    | Search access to the indexes your rules read | A saved search runs as its owner, which is the deploy account for rules it creates |

    Keep this account separate from the read-only account you created for Brava. Brava's
    [Permissions → Applying fixes and new detections](https://docs.brava.security/hygiene/permissions/#optional-applying-fixes-and-new-detections)
    lists the same write permissions.

- An **authentication token** for that account in each deployment (**Settings → Tokens**, token authentication
  enabled). The workflows send it as `Authorization: Bearer <token>`.
- In **Dev**, the Brava test index in the deploy role's **Indexes → Disallowed** (`srchIndexesDisallowed`), as for every
  role that runs your searches, so the pipeline's rules never read Brava's test events on their own schedule (see the
  warning in [Connect Splunk](https://docs.brava.security/hygiene/integrations/connect-splunk/#6-optional-enable-detection-tests-in-a-test-index)).
- The management port (`8089`) reachable from the runner:
    - **Splunk Cloud Platform**: add the runner's egress IP to the **`search-api` IP allow list**, in Splunk Web or with
      the Admin Config Service (`POST https://admin.splunk.com/<stack>/adminconfig/v2/access/search-api/ipallowlists`).
      GitHub-hosted `ubuntu-latest` runners change IP addresses, so run the deploy jobs on a runner with a fixed egress
      IP (a self-hosted runner, or a GitHub-hosted larger runner with a static IP address) and set `runs-on:` to it.
    - **Splunk Enterprise**: open `8089` to the runner. If the port uses a certificate from your own CA, add the CA
      certificate to the runner and set `CURL_CA_BUNDLE` to its path in the deploy steps; don't turn off certificate checks.
- For each deployment: its management API URL, `https://<host>:8089` (on Splunk Cloud, `https://<stack>.splunkcloud.com:8089`).

Check the token, the URL and the network path from the runner (or any machine with the same egress IP):

```bash
curl -sS --fail-with-body -H "Authorization: Bearer $SPLUNK_DEV_TOKEN" "https://splunk-dev.example.com:8089/servicesNS/nobody/search/saved/searches?output_mode=json&count=5" | jq -r '.entry[].name'
```

If it lists saved searches from your Dev deployment, the deploy account and settings work.

## Repository layout

One YAML file per rule:

```text
rules/
  okta_new_api_token_created.yml
  suspicious_powershell_download.yml
```

`rules/okta_new_api_token_created.yml`:

```yaml
name: Okta - New API Token Created
description: An Okta administrator created a new API token. API tokens give long-lived access to the Okta API.
search: |
  index=okta sourcetype="OktaIM2:log" eventType="system.api_token.create"
  | stats count min(_time) as first_seen by actor.alternateId, client.ipAddress
schedule:
  run_every_minutes: 15
  lookback_minutes: 15
  lag_minutes: 5
severity: medium
throttle:
  fields: [actor.alternateId]
enterprise_security:
  security_domain: identity
  mitre_attack: [T1098.001]
alert_settings:
  actions: notable,email
  action.email.to: soc@example.com
```

| Field | Required | Becomes in Splunk |
|---|---|---|
| `name` | Yes | The saved search name. It identifies the rule in Dev and Prod, and it is the rule Brava tests |
| `description` | Yes | `description` (and the notable's rule description with Enterprise Security) |
| `search` | Yes | `search`: the SPL, as you would type it in the search bar |
| `schedule.run_every_minutes` | Yes | `cron_schedule`. Use a value that divides an hour (`5`, `10`, `15`, `30`) or a day (`60`, `120`, `180`, `240`, `360`, `480`, `720`, `1440`); other values run hourly |
| `schedule.lookback_minutes` | Yes | `dispatch.earliest_time` (`-15m`) and `dispatch.latest_time` (`now`) |
| `schedule.lag_minutes` | No | Shifts the window back for late-arriving events: `-20m@m` to `-5m@m` for the example |
| `severity` | Yes | `informational`, `low`, `medium` or `high`: `alert.severity` `1`, `3`, `4` or `5`, and the notable severity |
| `throttle` | No | `alert.suppress` for one lookback window; `fields` sets `alert.suppress.fields`. `throttle: {}` throttles without fields |
| `enterprise_security` | With ES | Makes the rule a correlation search. `security_domain` (`access`, `endpoint`, `network`, `threat`, `identity` or `audit`) is required; `mitre_attack` fills the MITRE ATT&CK annotations. Leave the whole block out on Splunk without ES |
| `alert_settings` | No | **Prod only**: any other saved-search settings, sent as written, for example extra alert actions. With Enterprise Security, list `notable` in `actions` too |

Every rule is also deployed scheduled and enabled (`is_scheduled=1`, `disabled=0`), triggering when the search returns
any result (`alert_type=number of events`, `alert_comparator=greater than`, `alert_threshold=0`), with one alert per run
(`alert.digest_mode=1`). These are the settings Brava uses when it creates a Splunk detection itself.

The pipeline finds the deployed rule by `name` in each SIEM, across all apps, so you don't need to track where each rule
lives. A new rule is created in `SPLUNK_APP`, shared with the app; an existing one is updated where it is. If the name
matches more than one saved search (in several apps, or a private copy next to the shared one), the deploy step stops
before changing that rule and lists the matching Splunk IDs.

## Stage 1: check the rule on the pull request

For each new or changed rule file, run Brava's checks on the file. Nothing is uploaded or changed in Splunk:

```bash
id=$(brava run sweep create --siem "Splunk Dev" --file rules/okta_new_api_token_created.yml --json | jq -er .id)
brava run sweep watch "$id" --fail-on high
```

- The same command works for new and changed rules: Brava treats the live saved search with the same name as an
  earlier version of the rule, not as a duplicate.
- Findings fail the run at or above `--fail-on` (exit `2`). The output says the run checked undeployed rule text, and
  the Brava console is not updated, because the rule is not deployed yet.

## Stage 2: deploy to Dev

After the pull request is merged, the `dev` job turns each changed file into saved-search settings with `yq` and `jq`,
looks the name up in Dev, and creates or updates the saved search:

```bash
enc=$(jq -rn --arg s "$name" '$s | @uri')
auth="Authorization: Bearer $SPLUNK_TOKEN"

# Every saved search with this name, in any app and of any owner (404: none).
curl -sS -H "$auth" "$SPLUNK_URL/servicesNS/-/-/saved/searches/$enc?output_mode=json"

# None: create it in SPLUNK_APP, shared with the app.
curl -sS --fail-with-body -H "$auth" --data-binary "name=$enc&$body&output_mode=json" \
  "$SPLUNK_URL/servicesNS/nobody/$SPLUNK_APP/saved/searches"

# One: update it where it is (servicesNS/nobody/<its app>/… for a shared search).
curl -sS --fail-with-body -H "$auth" --data-binary "$body&output_mode=json" \
  "$SPLUNK_URL/servicesNS/nobody/<app>/saved/searches/$enc"
```

`$body` holds the form-encoded settings built from the file. A shared saved search is always written through the
`nobody` namespace: writing it through its owner makes Splunk save a private copy and leave the running search unchanged.

**In Dev the rule runs but alerts no one.** It is scheduled and enabled, so it runs like it will in Prod, but the
workflow clears its alert actions (`actions=` empty), turns off alert tracking (`alert.track=0`, so nothing is added to
Triggered Alerts) and, with Enterprise Security, keeps it a correlation search with notable creation off
(`action.notable=0`), so it raises no notable events. `alert_settings` from the file aren't sent to Dev.

## Stage 3: verify on Dev

Ask Brava to test the rule and wait for the verdict. `--rule` is the saved search name:

```bash
id=$(brava run test create --siem "Splunk Dev" --rule "Okta - New API Token Created" --json | jq -er .id)
brava run test watch "$id" --fail-on high
```

Brava reads the saved search from Dev, sends test events that should trigger it to the test index over HEC, and runs the
rule's search against that index as a one-off search job. It never dispatches or edits your saved search. Rules that read
a data model (`| tstats … from datamodel=…`) need the test index in the matching `cim_*_indexes` macros and
`index!=<test index>` in the rule's `tstats` `where` clause; see
[Connect Splunk → Enable detection tests in a test index](https://docs.brava.security/hygiene/integrations/connect-splunk/#6-optional-enable-detection-tests-in-a-test-index).

What happens next depends on the **test gate**, `BRAVA_TEST_GATE` (see
[Store the settings in GitHub](#store-the-settings-in-github)):

| Exit code | Meaning | `warn` (default) | `block` |
|---|---|---|---|
| `0` | The rule fired and no finding reached `--fail-on` | Promote to Prod | Promote to Prod |
| `2` | The rule did not fire, a check failed, or a finding reached `--fail-on` | Promote to Prod, with a warning | Stop and fix the rule |
| `4` | No answer: inconclusive, or the rule isn't driven by telemetry | Promote to Prod, with a warning | Stop, or review and promote manually |
| `1` / `3` | Request error, or the local wait timed out | Promote to Prod, with a warning | Re-run |

Start with `warn`. Every rule is still tested and every result is reported on the workflow run, but a test that didn't
pass doesn't hold back Prod. Stage 1 still blocks: a rule with a High finding never gets this far. Once the test results
match what you expect for your rules, switch to `block`, so a rule reaches Prod only after it fired in Dev.

Only one test runs per SIEM at a time; `create` waits for a free slot (up to `--timeout`, default 45 minutes). Verdicts
and inconclusive reasons are explained in
[Detection Telemetry Testing](https://docs.brava.security/hygiene/detection-testing/#verdict-states).

## Stage 4: deploy to Prod

After stage 3, unless the test gate stopped the rule, the `prod` job runs the stage 2 lookup and create-or-update
against Prod with the Prod URL and token. **In Prod the rule alerts as the file defines**: alert tracking on
(`alert.track=1`), with Enterprise Security a notable event for every run with results (`actions=notable`,
`action.notable=1`, with the file's severity and security domain), plus everything in `alert_settings`.

The `prod` job runs in the `splunk-prod` GitHub environment. To require a person's approval before Prod, add required
reviewers to it under **Settings → Environments**.

## Store the settings in GitHub

The workflows read credentials from GitHub **secrets** and deployment settings from GitHub **variables**. Add them under
your repository's **Settings → Secrets and variables → Actions**, or at the organization level to share them across
repositories.

| Name | Type | Value |
|---|---|---|
| `BRAVA_API_TOKEN` | Secret | Your Brava API key (see [In Brava](#in-brava)) |
| `SPLUNK_DEV_TOKEN` | Secret | The deploy account's authentication token in Dev |
| `SPLUNK_PROD_TOKEN` | Secret | The deploy account's authentication token in Prod |
| `SPLUNK_DEV_URL`, `SPLUNK_PROD_URL` | Variables | The management API URLs, for example `https://splunk-dev.example.com:8089`, without a trailing slash |
| `SPLUNK_APP` | Variable | Optional. The app new rules are created in, for example your detections app; `search` (Search & Reporting) when unset |
| `BRAVA_TEST_GATE` | Variable | Optional. `warn` (the default when unset) or `block`; see [Stage 3](#stage-3-verify-on-dev) |

GitHub stores secrets encrypted and masks them in job logs; variables are shown in plain text. Pull requests opened from
a fork don't receive secrets, so open rule changes from branches in the same repository. See GitHub's
[Using secrets in GitHub Actions](https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions).

## Files

| File | What it is |
|---|---|
| [`detections-pr.yml`](detections-pr.yml) | Stage 1: on pull requests, check every new or changed rule file with Brava. Nothing is uploaded to the SIEM. |
| [`detections-deploy.yml`](detections-deploy.yml) | Stages 2 to 4: on merge, deploy changed rules to Dev with Splunk's REST API, test them with Brava's injected telemetry, then deploy them to Prod. |
| [`detections-test.yml`](detections-test.yml) | If you already have a deploy workflow and can't change it: test the rules it deployed after it finishes. Reports only; it can't hold back Prod. |
| [`snippets/brava-test-job.yml`](snippets/brava-test-job.yml) | If you already have a deploy workflow: a `brava-test` job to add between your Dev and Prod jobs. Not a complete workflow. |
| [`snippets/dev-cleanup-after-test.sh`](snippets/dev-cleanup-after-test.sh) | Optional: delete each rule from Dev right after its test. Paste into the `dev` job's loop in `detections-deploy.yml`. |
| [`snippets/dev-cleanup-job.yml`](snippets/dev-cleanup-job.yml) | Optional: delete the tested rules from Dev once they are in Prod. Add under `jobs:` in `detections-deploy.yml`. |

## Using them

1. Copy the workflows you need into your repository's `.github/workflows/` folder. GitHub doesn't read subfolders of it.
2. Change:
    - **SIEM name**: `Splunk Dev` is an example. Replace it with your Dev SIEM's name or ID from `brava siems list`, in
      `BRAVA_SIEM` in the pull-request workflow and in `brava run test create --siem` in the deploy workflow.
    - **Rule folder**: the workflows expect your rules in `rules/` at the root of the repository. Change `rules/` in four
      places: the `paths:` filter of each workflow and the `git diff` command in each. Subfolders are included: `**` in
      `paths:` and `*` in `git diff` both match files in subfolders. If your rule files end in `.yaml`, change the
      extension in the same four places.
    - **Moved rule files**: `git diff` reports a moved file as a rename, and `--diff-filter=AM` skips renames, so a rule
      moved to another folder is neither checked nor deployed. If you move rules between folders, add `--no-renames` to
      both `git diff` commands.
    - **Branch**: `main` in the deploy workflow's `branches:`, if your default branch has another name.
    - **Runner**: on Splunk Cloud Platform, set `runs-on:` of the `dev` and `prod` jobs to the runner whose egress IP is
      on the `search-api` allow list (see [In Splunk](#in-splunk)).
    - **Prod approval**: the `prod` job runs in the `splunk-prod` environment. GitHub creates it on first use with no
      protection; add required reviewers to it under **Settings → Environments**.
    - **Rule names**: rules are found by `name`, so names must be unique across all your folders. Two files with the same
      name deploy over the same saved search.
3. Add the secrets and variables listed under [Store the settings in GitHub](#store-the-settings-in-github). If your
   repository already uses one of these names for something else, give ours another name in both the repository
   settings and the workflows.

Every changed rule is tested before the `dev` job finishes, and the job summary lists each rule's result. With
`BRAVA_TEST_GATE` set to `warn` (the default), rules whose test didn't pass get a warning on the workflow run and still
go to Prod. With `block`, the `dev` job fails if any rule's test didn't pass, and nothing from that run is deployed to
Prod; rules that passed are already live in Dev, so fix the failing rule in a new pull request. Either way, a rule that
can't be deployed to Dev stops the job at once.

### Delete the rule from Dev after testing (optional)

As written, a tested rule stays in Dev, scheduled with no alert actions, and the next change to it updates it in place.
To keep Dev free of pipeline rules, delete each rule after Brava's test has finished:

- **Right after stage 3**: paste [`snippets/dev-cleanup-after-test.sh`](snippets/dev-cleanup-after-test.sh) into the
  `dev` job's loop, after the `case` … `esac` block. It deletes the saved search the loop just deployed
  (`DELETE …/saved/searches/<name>`), unless the local wait timed out and the test is still running.
- **Once it is in Prod**: add [`snippets/dev-cleanup-job.yml`](snippets/dev-cleanup-job.yml) under `jobs:`. It runs after
  the `prod` job succeeds and deletes every Dev saved search with each tested rule's name. If the `dev` job blocked the
  run, or Prod failed or wasn't approved, it doesn't run and the rules stay in Dev.

Deleting needs the same **Write** permission on the rule's app as updating it. The next change to the rule creates it
in Dev again. Brava's test results stay in Brava.

### Add Brava's injection test to a deploy workflow you already have

If you already deploy saved searches to your Dev Splunk with your own workflow, add stage 3 to it instead of using
`detections-deploy.yml`:

- **A job in your existing workflow (recommended)**: add the `brava-test` job from
  [`snippets/brava-test-job.yml`](snippets/brava-test-job.yml). Your Dev upload job exports the saved search names it
  deployed, one per line (Splunk names often contain spaces), and your Prod job, if it is in the same workflow, waits for
  `brava-test`. With `warn`, the `brava-test` job always succeeds and your Prod job runs; with `block`, a test that
  didn't pass fails the job and your Prod job is skipped.
- **A separate workflow**: if you can't change your workflow, add [`detections-test.yml`](detections-test.yml) on your
  default branch and set `workflows:` to your deploy workflow's `name:`. It starts when that workflow succeeds, finds the
  rule files the commit changed (compared with its first parent) and tests those rules by `name`. It only reports: it
  can't hold back Prod.

## Notes

- **Deleted rule files** are not handled above: removing a rule from Git leaves the saved search in Splunk. Disable or
  delete it in Splunk, or extend the pipeline.
- **Rules edited in Splunk Web** are overwritten by the next deployment from Git, for every setting the file and the
  pipeline set. Make changes in Git.
- **Enterprise Security** writes the change at once and the correlation search runs with it on its next scheduled run;
  ES's own detection editor can take up to 10 minutes to show changes made through the REST API.
- **Pinned CLIs**: the workflows set up Python with `actions/setup-python`, because `pip install` into the runner's own
  Python on `ubuntu-latest` fails with `externally-managed-environment`. They pin `brava-cli` so a new release doesn't
  change your pipeline until you change the pin. `brava doctor` fails the job early, with a clear reason, if the Brava
  API key or URL isn't set up right. `curl`, `jq` and `yq` come with `ubuntu-latest`; install them on a self-hosted runner.
- **Test events** sent in stage 3 stay in the Dev test index for its retention period and count toward Dev's daily
  license usage. Give the test index a short retention, such as 7 days.
- **Splunk's REST API** is maintained by Splunk. The
  [saved/searches endpoints](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions)
  in the REST API Reference are the reference for every setting, and
  [Use authentication tokens](https://help.splunk.com/en/splunk-cloud-platform/administer/manage-users-and-security/10.1.2507/authenticate-into-the-splunk-platform-with-tokens/use-authentication-tokens)
  covers tokens.
