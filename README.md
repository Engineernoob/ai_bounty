# Sentinel

Terminal-first assistant for authorized bug bounty and internal security testing.

The assistant runs an end-to-end workflow:

1. Confirm authorization and target scope.
2. Perform passive-first reconnaissance with certificate transparency, DNS wordlist resolution, and live HTTP probing.
3. Run bounded, low-impact web checks for headers, cookies, CORS, exposed files, forms, GraphQL indicators, and DApp/web3 surface.
4. Optionally run Solidity static checks against local `.sol` files or contract source directories.
5. Store hunt memory in SQLite so future runs can recommend techniques that previously produced confirmed findings for detected technologies.
6. Generate a Markdown report suitable to refine for HackerOne, Bugcrowd, or an internal security tracker.

It also includes a six-stage program workflow that starts from a policy URL:

1. Parse the bounty policy, write `scope.yml`, and generate a tactical hunt plan.
2. Run recon and hunting with the parsed scope loaded.
3. Check likely duplicates against public HackerOne disclosures and cached hacktivity data when available.
4. Add evidence-only impact amplification notes.
5. Write one HackerOne/Bugcrowd-ready Markdown report per non-duplicate confirmed finding.
6. Log the run and optional manual submissions to a local SQLite tracker.

## Safety Model

This tool is designed for systems you own or have explicit written permission to test.

Built-in controls:

- Authorization checkpoint before a run starts.
- Stage checkpoints before recon, hunting, and report generation.
- Root-domain scope enforcement.
- Optional blocking of private/reserved IP targets unless `--allow-private` is supplied.
- Per-host request budgets and request delay.
- Passive-first recon and non-destructive validation checks.

The tool does not perform credential attacks, destructive exploitation, persistence, shell upload, data dumping, or denial-of-service testing.

## Quick Start

```bash
python3 bounty.py autopilot example.com
```

For non-interactive authorized runs:

```bash
python3 bounty.py autopilot example.com --yes --max-hosts 25 --delay 1.0
```

You can omit the `autopilot` subcommand:

```bash
python3 bounty.py example.com --yes
```

Review learned memory:

```bash
python3 bounty.py memory
```

Run with local Solidity source:

```bash
python3 bounty.py autopilot example.com --contract-path ./contracts
```

Enable the extra active GraphQL introspection check:

```bash
python3 bounty.py autopilot example.com --active-validation
```

Run the full six-stage program workflow from a policy URL:

```bash
python3 bounty.py program https://hackerone.com/example --yes
```

For local/offline policy parsing and smoke testing:

```bash
python3 bounty.py program fixtures/h1_policy.html --yes --target example.com --timeout 0.2
```

The program workflow writes:

```text
scope.yml
tactical_hunt_plan.md
~/.sentinel/reports/
~/.sentinel/cache/
~/.sentinel/submissions.sqlite3
```

## AI Hook

The default assistant uses heuristic prioritization plus SQLite memory. To connect your own LLM or local model, pass a command that accepts a JSON file path and prints Markdown:

```bash
python3 bounty.py example.com --ai-command "python3 ./my_report_advisor.py"
```

The command receives hunt context containing target, live hosts, findings, and notes. This keeps provider choice and API keys outside the scanner.

## Output

Reports are written to `reports/` by default:

```text
reports/example_com_YYYYMMDD_HHMMSS_report.md
```

Memory is stored in:

```text
.bounty_memory/memory.sqlite3
```

## Common Options

```text
--max-hosts N                 Limit scoped hosts probed during recon
--max-requests-per-host N     Cap requests per host
--delay SECONDS               Delay between requests to each host
--timeout SECONDS             Network timeout
--wordlist FILE               Custom subdomain prefixes
--contract-path PATH          Solidity file or directory, repeatable
--reports DIR                 Report output directory
--memory PATH                 SQLite memory location
--allow-private               Permit private/reserved IP targets for internal scopes
--yes                         Confirm authorization and checkpoints
```

Program workflow options:

```text
--target DOMAIN               Override extracted target
--platform hackerone|bugcrowd|generic|auto
--scope-out scope.yml         Generated policy scope file
--cache ~/.sentinel/cache     Duplicate-check cache
--tracker ~/.sentinel/submissions.sqlite3
--record-submission           Prompt for manual platform submission IDs/URLs
```
