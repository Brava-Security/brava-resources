# Detections as code

Validate detection rules from your Git pipeline with the [Brava CLI](https://docs.brava.security/cli/), for Google SecOps,
Splunk, CrowdStrike Falcon Next-Gen SIEM and SentinelOne Singularity AI SIEM.
Every rule change gets the same evidence a Brava Hygiene sweep and a synthetic-telemetry test produce in the
console, as a check on the pull request, a nightly regression, or a post-deploy verification.

Three modes, one command surface:

| Mode | What Brava does | Writes to the SIEM | Where to run it |
|---|---|---|---|
| `test` | Hygiene checks Q1 routing, Q2 extraction, Q3 normalization, Q6 delivery, then injects a few `SIMULATION`-labelled events and runs Q4: did the rule fire | Yes, 1 to 3 events (never more than 20), labelled as test events | Dev SIEM with detection telemetry testing enabled |
| `dry-run` | The same checks, no injection (`brava run test --dry-run`) | No | Any SIEM |
| `sweep` | Every check a full Brava sweep runs for that one rule, plus log-type and feed warnings, then refreshes the rule's row in the Brava console | No | Any SIEM, including read-only production |

## Prerequisites

1. Your SIEM connected to Brava Hygiene. For `test`, detection telemetry testing enabled on the dev SIEM (see
   [Detection telemetry testing](https://docs.brava.security/hygiene/detection-testing/#prerequisites-and-setup)
   and the pipeline README for your SIEM below).
2. A Brava API key with scopes `hygiene:read` and `hygiene:detections:test`: in the Brava console, click your avatar
   (top right) > **API Keys** > **Create API Key** (requires the admin role). Create it from a dedicated integration
   user (keys stop working if their creator is removed from the tenant).
3. Rules stored as files in Git. Brava tests the live rule, so a pipeline that tests a rule must deploy it to the
   SIEM first. The [`github/pipeline/`](github/pipeline/) workflows also check a rule file's text before it is
   deployed (`brava run sweep create --file`, brava-cli 0.4.0 or later).

Check the key once from a terminal:

```bash
pip install brava-cli
export BRAVA_API_TOKEN=brava_…  BRAVA_URL=https://console.brava.security
brava doctor
brava siems list
```

## Layout

### Pipelines

Check rule files on pull requests, deploy to Dev with your SIEM's own API or CLI, test with injected telemetry,
then deploy to Prod. Each folder also has snippets for adding Brava's test to a deploy workflow you already have.

| Path | SIEM |
|---|---|
| [`github/pipeline/google-secops/`](github/pipeline/google-secops/) | Google SecOps: YARA-L rules, deployed with Google's SecOps CLI. The workflows from the [Detection-as-Code Pipeline](https://docs.brava.security/hygiene/detection-as-code/) guide. |
| [`github/pipeline/splunk/`](github/pipeline/splunk/) | Splunk Enterprise and Splunk Cloud Platform, including Enterprise Security: saved searches and correlation searches, deployed through the Splunk REST API. |
| [`github/pipeline/crowdstrike-ng-siem/`](github/pipeline/crowdstrike-ng-siem/) | CrowdStrike Falcon Next-Gen SIEM: correlation rules, deployed through the Falcon API. |
| [`github/pipeline/sentinelone/`](github/pipeline/sentinelone/) | SentinelOne Singularity AI SIEM: scheduled PowerQuery custom detection rules, deployed through the Management API. |

### Action and examples (Google SecOps)

| Path | What it is |
|---|---|
| [`github/action/`](github/action/) | A composite GitHub Action: installs the CLI, validates a list of rules, writes a job summary, annotations and a results directory, and fails when a rule fails. Reference it as `Brava-Security/brava-resources/detections-as-code/github/action@main`. |
| [`github/examples/pr-gate.yml`](github/examples/pr-gate.yml) | Changed rules must fire in dev before merge. Sticky PR comment with one row per rule. |
| [`github/examples/nightly-regression.yml`](github/examples/nightly-regression.yml) | Scheduled re-test of a curated list, with a tracking issue on failure. Catches silent field or value drift. |
| [`github/examples/post-deploy-prod-sweep.yml`](github/examples/post-deploy-prod-sweep.yml) | After a merge deploys to production, sweep each changed rule on every production SIEM in parallel. |
| [`github/examples/on-demand.yml`](github/examples/on-demand.yml) | Run any mode on any rules against any SIEM from the Actions tab. |
| [`github/examples/all-in-one.yml`](github/examples/all-in-one.yml) | PR gate, nightly and on-demand in one standalone file without the composite action. |
| [`github/regression-rules.example.txt`](github/regression-rules.example.txt) | Template for the nightly list. Copy to `.brava/regression-rules.txt`. |

## Adopting an example

1. Copy the example into `.github/workflows/` of your detections repo.
2. Add the repo secret `BRAVA_API_TOKEN` and the variables the example names (`BRAVA_SIEM_DEV`, or
   `BRAVA_SIEMS_PROD` as a JSON array). SIEM names must match `brava siems list` exactly.
3. Replace the `Deploy` step with your content-sync command and point `rules-dir` at your rules if they are not under `rules/`.
4. Pin the action to a tag or commit (`...@<sha>`) once you adopt it; `@main` tracks this repo.
5. Optional: branch protection that requires the PR gate check.

## Reading results

Every run produces a job summary with one row per rule, annotations on the rule file for failures and warnings,
and a results directory with the full JSON per rule.

| Result | Meaning |
|---|---|
| pass | Checks passed and the rule fired (`test`), or no finding at or above `fail-on` |
| fail | A check failed, the rule did not fire (`NOT_FIRED`), or a finding at or above the threshold. The annotation carries the suggested fix. |
| no answer | Inconclusive, for example `NOT_TELEMETRY_DRIVEN`, or `BLOCKED_UPSTREAM` because no data for that log type reaches the SIEM. Warning only, unless `strict: "true"`. |
| timed out | The watcher gave up; the run continues server-side and the annotation shows the resume command. |

The underlying CLI exit codes are `0` pass, `1` request or auth error, `2` gate failed, `3` local timeout, `4` no answer.
Verdicts are documented at [Detection telemetry testing → Verdict states](https://docs.brava.security/hygiene/detection-testing/#verdict-states).

## Good to know

- Brava runs one sweep and one test at a time per SIEM. The examples queue runs with a concurrency group and the
  CLI retries while the slot is busy, up to 45 minutes by default.
- A `test` can take from under a minute to about 45 minutes, mostly waiting for injected events to become searchable.
  Injected events persist for the SIEM's retention period and count toward ingestion quota.
- A sweep's log-type and feed warnings never fail the run. If a full Brava sweep is running at the time, the console
  is not refreshed and the row says so; run the sweep again later.
- Rules that read only lookups, reference lists or entity data settle as `NOT_TELEMETRY_DRIVEN` and are reported as warnings.
