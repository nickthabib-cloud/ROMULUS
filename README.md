# ROMULUS

> **Early proof of concept, under active daily development.** I'm actively brainstorming changes and improvements. I just threw it together and I'm not married to anything - I appreciate any reccomendations!

**ROMULUS is a defensive threat-hunting tool.** It searches host and network telemetry for signs of compromise and reports what it finds as ranked, cited findings, incidents and an attack-path timeline.

It is built for cyber defense teams (Cyber Protection Teams, SOC and incident-response analysts) who are dropped onto a network with logs in Elasticsearch or OpenSearch, sessions in Arkime and packet captures on disk.

ROMULUS works **with or without an AI model**. Initial finding comes from deterministic, typed detection rules. The AI investigating agent works on top of those results, correlating and furthering investigations with custom queries and follow ups. operating without the model just presents analysts with rules/signature based query results for analysis.

---

## How it works

1. **Sweeps** the hunt window across your sources with a catalog of typed detection rules: web shells, reverse shells, credential-file reads, downloads piped to a shell, firewall tampering, privilege-escalation tooling, port scans, beaconing, suspicious IDS alert stacks, indicator matches and much more. The goal is to find any malicious activity the telemetry can show, on any mission network. The detection catalog is being built from systematic research:
  - MITRE ATT&CK Enterprise and ICS techniques;
  - Public detection corpora (Sigma, CAR, Atomic Red Team, LOLBAS/GTFOBins, ET Open and others);
  - Any telemetry family a hunt may meet: Windows, AD, Linux, macOS, identity and cloud logs, network devices, Zeek, Suricata, PCAP and ICS protocols.
3. **Reads packets** for the sessions that matter: it fetches them from Arkime by session ID and decodes them with TShark (for example, a file whose content does not match its claimed type).
4. **Expands** from the strongest findings along typed links (the same process tree, the same login session, the same network flow) and judges the linked activity in that context: discovery commands, privilege probing, credential access, data staging and lateral movement that would be too weak on their own.
5. **Assembles incidents**: findings joined by observed links, with a cited, time-ordered narrative. Inferred links are shown, but always labelled as hypotheses.
6. **Ai Agent Investigation**: Ai agent reviews initial round of sweeps and develops hypothesis. It then follows leads, creats custom queries, and develops its own attack path narrative based on further findings.
7. **Reports**: an immutable report revision (JSON manifest, technical Markdown, executive DOCX and an indicator export as CSV and STIX 2.1) and a browser UI with findings, incidents and an attack-path timeline.



## Current Supported data

| Source | Today | Planned |
|---|---|---|
| Linux auditd | ✓ | |
| Linux journal | ✓ | |
| Apache access and error logs | ✓ | other web servers |
| Suricata alerts and flows (Filebeat EVE, or as Malcolm indexes them) | ✓ | |
| Arkime sessions (via its Elasticsearch indices) | ✓ | |
| PCAP via Arkime and TShark | ✓ | more protocols |
| Zeek logs (conn, DNS, HTTP, TLS and certificates, files, SSH, notice, weird, signatures, intel, SMB, DCE-RPC, Kerberos, NTLM, RDP, VNC, LDAP, DHCP, software and the other application logs), as Malcolm, the Elastic Zeek integration or Security Onion index them | ✓ | plain Zeek JSON; ICS logs |
| Windows / Active Directory, cloud and identity logs, ICS protocols | | ✓ |

Sources are read through Elasticsearch (8 or later) or OpenSearch (2.4 or later) with **read-only** credentials. ROMULUS never writes to your telemetry: each flavor has its own list of the read requests ROMULUS may send, and every other request is refused before it leaves the process. ROMULUS confirms the flavor and version from the cluster itself and refuses to run against one that does not match `ES_FLAVOR`. `romulus doctor` also checks that the account is read-only: on Elasticsearch from its privileges; on OpenSearch only when the security plugin lists the account's roles and each one is a role named in `ES_READ_ONLY_ROLES`. When that cannot be shown, it warns, and the request list is the write guard.

The Arkime viewer can sit behind a proxy under a path prefix (`ARKIME_BASE_PATH`, e.g. `/arkime` behind Malcolm's web server) with digest or basic authentication (`ARKIME_AUTH`).

## Findings and lanes

| Lane | Meaning |
|---|---|
| `urgent` | Strong evidence of attacker activity; look now |
| `high` | Strong indicator that needs confirmation |
| `lead` | Worth an analyst's look; uncertain or grouped activity (batches say so) |

Nothing that might be attacker activity is dropped: noise is handled by grouping similar records into one finding, never by hiding them.

**Mentions.** Text that no parser reads is still looked at. The sweep matches curated, sourced patterns (literal strings and a linear-time subset of regular expressions, loaded from `content/mentions/*.yaml`) against the raw message text of every record it reads but cannot normalize. A match is a **mention**: text a record contains, never an action. Mentions have their own lane between context and lead, so they never reach a reportable lane on their own. They are listed apart from findings, with their pattern, host, line count and the raw line as a citation, in the report, the web *Mentions* tab and the AI agent's starting brief. A pattern's ATT&CK tags are shown as the pattern's metadata, not as an observed technique. Only typed evidence makes an action-level finding. The pool is bounded per pattern, per host and per hunt, and its coverage says what was not scanned or not kept.

## Requirements

- Currently A Linux host for ROMULUS (it is developed on Ubuntu)
- Python 3.12+
- Elasticsearch or OpenSearch holding the telemetry, and an account with read access to the indices only
- Arkime (sessions, and the PCAP its viewer serves) and TShark, which decodes the packets ROMULUS fetches from Arkime
- Optional: a model server for the AI agent (see [AI investigating agent](#ai-investigating-agent)); hunts run without one

## Quick start

For a step-by-step setup (install, `.env`, web exposure, doctor, accounts, a first hunt, troubleshooting, and backup and restore), see the [operator quick-start](docs/OPERATOR_GUIDE.md).

The code, its venv and the `.env` all live under the ROMULUS home (`$ROMULUS_HOME/app`, `$ROMULUS_HOME/venv`, `$ROMULUS_HOME/.env`), the layout `scripts/deploy.ps1` creates and `scripts/web-restart.sh` expects:

```bash
export ROMULUS_HOME=~/romulus && mkdir -p "$ROMULUS_HOME" && chmod 700 "$ROMULUS_HOME"
git clone https://github.com/nickthabib-cloud/ROMULUS.git "$ROMULUS_HOME/app"
python3.12 -m venv "$ROMULUS_HOME/venv"
"$ROMULUS_HOME/venv/bin/pip" install -e "$ROMULUS_HOME/app"

cp "$ROMULUS_HOME/app/.env.example" "$ROMULUS_HOME/.env" && chmod 600 "$ROMULUS_HOME/.env"
# edit .env: ROMULUS_HOME (the same path, written out in full), ES_URL, ES_USERNAME/ES_PASSWORD (read-only), ES_INDEX_PATTERNS, ROMULUS_SECRET_KEY, Arkime settings

"$ROMULUS_HOME/venv/bin/romulus" --env-file "$ROMULUS_HOME/.env" doctor
"$ROMULUS_HOME/venv/bin/romulus" --env-file "$ROMULUS_HOME/.env" hunt start --start 2026-01-01T10:00:00Z --end 2026-01-01T17:30:00Z
"$ROMULUS_HOME/venv/bin/romulus" --env-file "$ROMULUS_HOME/.env" report <hunt-id>
```

**No internet on the host?** Build an offline bundle on a connected machine with `python scripts/build_offline_bundle.py`, carry the archive and its checksum across, and run the `install-offline.sh` it contains: it installs ROMULUS and every Python dependency, at the pinned versions the test suite runs on, with no network access, into the same layout. The host needs only its own Python (with `venv`) and, for the packet stage, TShark. See [Offline install](docs/OPERATOR_GUIDE.md#offline-install).

`doctor` checks connectivity, that the account is read-only, the configured indices, TShark, the PCAP paths and storage, the web UI's TLS setup and that the ROMULUS home is private to its owner, and tells you what to fix. Arkime and TShark are required only when `ES_INDEX_PATTERNS` includes an Arkime session index; without one the packet stage is skipped and `doctor` only warns about them. Each check has its own deadline (60 to 400 s; `--check-timeout SECONDS` sets one for all). A check that overruns is reported as timed out, a failure for a source, TShark or a model endpoint (a warning for Arkime and TShark when the packet stage would be skipped) and a warning otherwise, and the other checks still run. The storage checks open the database read-only: `doctor` never migrates it or writes its data (SQLite may create the empty `-wal`/`-shm` side files a read-only reader needs).

To use the browser UI:

```bash
"$ROMULUS_HOME/venv/bin/romulus" --env-file "$ROMULUS_HOME/.env" user add alice --role lead
bash "$ROMULUS_HOME/app/scripts/web-restart.sh"     # runs `romulus web` in the background on ROMULUS_WEB_BIND (default 127.0.0.1:8443)
```

On the default loopback bind the UI is plain HTTP and reachable only from the same machine. To serve it to other machines, give it a certificate and key; `romulus web` refuses plain HTTP on any other address. A self-signed pair for a small team:

```bash
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=romulus" -addext "subjectAltName=DNS:<romulus-host>,IP:<address>" -keyout "$ROMULUS_HOME/key.pem" -out "$ROMULUS_HOME/cert.pem" && chmod 600 "$ROMULUS_HOME/key.pem"
# .env: ROMULUS_WEB_BIND=0.0.0.0:8443  ROMULUS_WEB_TLS_CERT=$ROMULUS_HOME/cert.pem  ROMULUS_WEB_TLS_KEY=$ROMULUS_HOME/key.pem
```

List every name and address people will type for the UI in `subjectAltName`: browsers match a certificate against that list and ignore the CN, so one without it is never trusted. `romulus web` refuses to start with a key that every local user can read, accepts TLS 1.2 and 1.3 only, and sends `Strict-Transport-Security` under built-in TLS and under `ROMULUS_COOKIE_SECURE=1` (for one day by default; `ROMULUS_WEB_HSTS` sets another time or turns it off, see the operator guide).

Behind a TLS reverse proxy instead, keep the loopback bind, list the proxy's IP address in `ROMULUS_WEB_TRUSTED_PROXIES` (single addresses, comma-separated; `127.0.0.1` for a proxy on the same host) so the client address it forwards is used for the login throttle and the audit log, and set `ROMULUS_COOKIE_SECURE=1`. `ROMULUS_WEB_ALLOW_PLAINTEXT=1` accepts plain HTTP on the network for an isolated lab; `doctor` warns about it.

## Commands

| Command | What it does |
|---|---|
| `doctor` | Checks sources, privileges, tools, model endpoint (if any) and storage |
| `hunt start --start <ISO> --end <ISO> [--agent \| --no-agent]` | Runs a hunt: sweep, packet stage, expansion and incidents, then the AI agent when it is configured and requested (`AGENT_DEFAULT`, default `on`; `--agent`/`--no-agent` choose per hunt) |
| `hunt start ... --style directed --hypothesis "<text>"` | A hunt focused on one hypothesis |
| `hunt start ... --agent --effort quick\|standard\|deep [--agent-max-calls N ...]` | Choose the AI agent's budget for this hunt: a profile and optional per-limit values, pinned to the hunt |
| `hunt resume <id>` / `hunt status [id]` | Continue an interrupted or stopped hunt / show progress |
| `hunt stop <id> [--agent-only]` / `hunt stop <id> --force` | Ask a running hunt (or only its AI agent) to stop at its next safe point / end its worker process when it has not stopped within the grace period |
| `hunt extend <id> --calls N --tokens N --minutes N --source-queries N` (or `--effort deep`) | Give a hunt's AI agent more budget; a stopped or budget-limited agent continues from where it was, without sweeping again |
| `findings <id> [--lane urgent --lane high]` | List ranked findings |
| `report <id>` | Publish a new immutable report revision (JSON, Markdown, executive DOCX, indicator CSV and STIX) |
| `agent reassess <id> [--max-calls N] [--max-tokens N]` | Write a fresh AI assessment for a stored hunt, optionally with extra calls or tokens, and publish a new report revision |
| `triage <id> [--export FILE] [--no-run] [--force] [--allow-stale] [--agent-model ID]` | Run the AI triage pass (a labelled, promote-only order over the surfaced findings) on a finished hunt; `--export` writes its order as JSON, `--no-run` exports the stored pass. The deterministic report order stays authoritative |
| `indicators import <file> --name N --source S [--expires ISO] [--lane high\|lead\|context] [--severity S] [--reason TEXT] [--user NAME]` / `indicators export <list-id> [--version N] [--format yaml\|csv] [--out FILE]` | Import a local CSV or STIX/MISP JSON indicator file as a new list version (a high lane needs a lead account and a reason) / export a complete list version |
| `sigma import <dir> --upstream URL --commit ID` / `sigma list` / `sigma show <rule-id>` | Import a local Sigma rule directory (rules arrive as draft or reference-only), list or show the rules |
| `sigma activate <rule-id> --positive FILE --benign FILE [--lane lead\|high] [--reason TEXT]` / `sigma retire <rule-id>` | As a lead (its password is asked): activate a rule whose positive fixture matches and whose benign fixture does not, or retire it |
| `user add <name> --role lead\|analyst` | Create a web UI account (interactive) |
| `user disable\|enable\|passwd\|logout <name>` / `user role <name> --role lead\|analyst` | Disable or re-enable an account, change its password or role, or end its web sessions. Each change ends the account's open sessions |
| `web` | Serve the browser UI |
| `db compact` | Return the space freed by deleted hunts to the disk |
| `db backup <dir> [--with-env]` | Copy the database (one consistent snapshot, taken while the web UI and hunts run, and checked with SQLite's full integrity check), the reports and the site file into a new directory, with checksums. `.env` is copied only with `--with-env` |
| `db restore <dir> --home <home> [--force]` | Verify a backup and put it into a home that no process is using; `--force` replaces the database the home already has. See [Backup and restore](docs/OPERATOR_GUIDE.md#9-backup-and-restore) |

Add `--json` before the command (`romulus --json findings <id>`) for machine-readable output; `--env-file` goes there too.

## Configuration

All settings live in `$ROMULUS_HOME/.env` (template: [`.env.example`](.env.example)). Keep it `chmod 600` and never commit it. The main groups:

- **ROMULUS:** `ROMULUS_HOME`, `ROMULUS_WEB_BIND`, `ROMULUS_SECRET_KEY`, `MISSION_TIMEZONE`
- **Web UI exposure:** `ROMULUS_WEB_TLS_CERT` and `ROMULUS_WEB_TLS_KEY` (built-in TLS), `ROMULUS_WEB_TRUSTED_PROXIES`, `ROMULUS_COOKIE_SECURE`, `ROMULUS_WEB_HSTS`, `ROMULUS_WEB_ALLOW_PLAINTEXT` (see the browser UI notes above)
- **Elasticsearch/OpenSearch:** `ES_URL`, `ES_FLAVOR`, credentials or `ES_API_KEY`, TLS options, `ES_INDEX_PATTERNS`, `ES_READ_ONLY_ROLES` (OpenSearch)
- **Arkime and packets:** `ARKIME_URL`, `ARKIME_BASE_PATH`, `ARKIME_AUTH`, credentials, `PCAP_ALLOWED_DIRS`, `TSHARK_BIN`
- **Model (optional):** see below

**Site facts** live in `$ROMULUS_HOME/site/collection.yaml`. A lead edits them on the web UI's **Site setup** page:

- what each group of Windows hosts collects (Sysmon event ids, audit policy subcategories, command lines in 4688, PowerShell script blocks, event log channels);
- the domain controllers and directory-sync accounts;
- ICS control-host addresses: every host that legitimately sends write or control commands, including HMI,
  SCADA, engineering stations, and PLCs, gateways or data concentrators acting as masters;
- the site's internal networks. These can be set here or with `ROMULUS_INTERNAL_NETWORKS`/`ROMULUS_EXTERNAL_NETWORKS` in `.env`, but not both.

Tick the sync-account declaration after checking the site's complete list, including when the checked list is empty. An empty list saved without that declaration leaves authorization unresolved.

Windows logs cannot show whether a kind of event was being recorded at all. Results therefore name the collection that was not attested, so analysts can see where the hunt was blind. ROMULUS reports what it finds; it never claims that nothing is there. Every change is validated and audited, and hunts record the file's digest. A stopped hunt cannot resume after the file changes; start a new hunt over its window instead.

## AI investigating agent

After the deterministic stages, the AI agent reads everything ROMULUS found, forms hypotheses about what the attacker did, follows leads through typed, read-only pivots and its own read-only source queries (bounded to the hunt's sources and window), and opens the report with a cited **AI assessment**, labelled as AI-generated and unconfirmed. It can add findings (marked as agent findings), but it can never hide, close or demote anything the deterministic layer found.

- It talks to the team's own model server, or to a remote model endpoint the operator has approved for the hunt's data. A remote endpoint needs the explicit opt-in `ROMULUS_MODEL_EGRESS=lab-public-data` and `https`, and every hunt and report that used it carries a banner naming the host and model.
- Usage is bounded by per-hunt budgets (calls, tokens, time, source queries, hypotheses, sessions and tool calls, optional cost). If a budget runs out, the deterministic results are unaffected.
- Each hunt pins its agent budget when it starts: a profile (**quick**, **standard** = the `.env` values, or **deep** for long mission hunts) plus optional per-limit values. Resumes read the pinned budget, so a later `.env` change only affects new hunts. More budget can be added later from the hunt's Run tab or with `hunt extend`. Analysts stay within the site ceiling (`AGENT_BUDGET_CEILING_MULTIPLIER`); only a lead can go above it.

### Stopping a hunt

The Run tab and `hunt stop` offer **Stop hunt** and **Stop agent**:

- The run checks for a stop before each source partition, stage, expansion link, model call, tool call and triage call. The packet, baseline, site-network check and ranking stages finish the step they are in first.
- It keeps everything it found and records who stopped it and when.
- The hunt stays partial: the report names what did not run and never presents it as complete.
- A stopped hunt can be resumed. Resuming runs again a sweep that was stopped part-way, then the stages that did not run.

If a run has not stopped within `ROMULUS_HUNT_STOP_GRACE_SECONDS`, a lead can force-stop it. This ends the hunt's own recorded worker process, identified by its pid and start time so a reused pid is never signalled. The hunt is left interrupted and resumable.

Analysts may stop or extend the hunts they started; leads may stop or extend any hunt. Every stop, force stop, extension and budget choice is audited.

### Model providers

`AGENT_PROVIDER` in `.env` picks how ROMULUS talks to the model:

| Provider | For | Notes |
|---|---|---|
| `openai_compatible` (default) | A team's own model server (vLLM, SGLang, llama.cpp `server`, LM Studio, TGI, Ollama's `/v1`), or a hosted API | Set `AGENT_BASE_URL`, `AGENT_MODEL` and, for a remote endpoint, `AGENT_API_KEY` |
| `ollama` | Small local runs on Ollama's native API | The context window is always explicit |
| `openai_responses` | OpenAI reasoning models through the Responses API (they take function tools only there) | The endpoint defaults to `https://api.openai.com/v1`, which is remote: it needs `ROMULUS_MODEL_EGRESS=lab-public-data`, the explicit opt-in for a remote endpoint the operator has approved for the hunt's data. Set `AGENT_MODEL` and `AGENT_API_KEY`; `AGENT_EFFORT` and `AGENT_THINKING_TOKENS` tune reasoning. Reasoning models can think silently for minutes, so set `AGENT_TIMEOUT_SECONDS` to 600 or more at effort `high` and above |
| `anthropic` | Claude models through the Claude Messages API | Install the optional SDK first (`pip install -e ".[anthropic]"`; `scripts/deploy.ps1 -Extras anthropic` on a host). The endpoint defaults to `https://api.anthropic.com`, which is remote: like any hosted API it needs `ROMULUS_MODEL_EGRESS=lab-public-data`, the explicit opt-in for a remote endpoint the operator has approved for the hunt's data. Set `AGENT_MODEL` to an exact model id and `AGENT_API_KEY`; `AGENT_EFFORT`, `AGENT_THINKING_TOKENS` and `AGENT_REFUSAL_FALLBACK` tune it (see `.env.example`) |

`romulus doctor` checks the configured provider with a tiny request that carries no telemetry.

Full design: [`docs/architecture/ai-investigating-agent.md`](docs/architecture/ai-investigating-agent.md).

- **Strong indicators are reported on their own, immediately.** Correlation and attack paths come second.
- **Nothing reportable is lost** to UI limits, model context or rendering. One report manifest feeds every output.
- **Read-only and on-site.** ROMULUS never writes to your telemetry and sends nothing off the host it runs on, except to a remote model endpoint the operator has explicitly opted into, which every hunt and report that used it names. Secrets never appear in logs, prompts or reports.


## Architecture

```
sources (ES/OpenSearch, Arkime, PCAP) ─► sweep ─► packet stage ─► expansion ─► incidents ─► report ─► JSON | Markdown | web UI
                                                                                  └─► AI agent (optional)
```

Python 3.12 modular monolith (`src/romulus/`), SQLite (WAL) as the single state store with Alembic migrations, FastAPI + Jinja web UI with local logins, roles, CSRF protection and a strict CSP. Details: [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) and the generated [`MODULE_MAP.md`](docs/architecture/MODULE_MAP.md).

## Security and intended use

- ROMULUS is for **authorized, defensive** threat hunting on networks you are permitted to analyze.
- The web UI serves plain HTTP only on loopback unless you opt out: give it a TLS certificate and key, or put it behind a TLS reverse proxy. Keep it on a trusted network; it is not built for exposure to the internet.
- Sessions are checked against the account on every request: logging out, disabling an account or changing its role or password ends its sessions at once. Failed logins are throttled per account and slowed per client address.


## Development

```bash
cd "$ROMULUS_HOME/app"
"$ROMULUS_HOME/venv/bin/pip" install pytest respx ruff
"$ROMULUS_HOME/venv/bin/python" -m pytest -q -p no:warnings
"$ROMULUS_HOME/venv/bin/ruff" check src tests
"$ROMULUS_HOME/venv/bin/python" scripts/archmap.py --check     # architecture dependency rules
```

Repository layout:

| Path | Contents |
|---|---|
| `src/romulus/` | `config`, `store`, `sources`, `evidence`, `detect`, `decide`, `hunt`, `agent`, `report`, `web`, `cli` |
| `tests/` | Unit, adversarial and regression tests |
| `content/` | Indicator lists and vendored MITRE ATT&CK data |
| `scripts/` | Deploy helper, offline bundle builder and installer, web restart, architecture map, live smoke test |
| `docs/architecture/` | Architecture, module map, AI agent design |

## Roadmap

- **Now:** detection breadth. Windows and Active Directory first (process, logon, persistence, registry, WMI, Kerberos and directory rules on Windows event logs and Sysmon).
- **Then:** testing on unseen datasets and hardening.

ROMULUS is built to find what is there. It reports what each rule searched and where it was blind, and never claims that nothing is there.


