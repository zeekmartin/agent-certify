# agent-certify — Structural verification of multiagent systems
# Copyright 2026 Cognitive Engineering (Switzerland)
# SPDX-License-Identifier: Apache-2.0
import json

import pytest
from conftest import session_graph

from agent_certify import AgentFIScanner, AnomalyDetector, Baseline, BaselineLearner
from agent_certify.cli import main


def make_baseline(**overrides) -> Baseline:
    """Baseline for a claude -> {Bash, Read, Write} star, with chosen spreads."""
    fields = {
        "learned_from": 10, "period_start": "2026-10-01T00:00:00Z", "period_end": "2026-10-27T00:00:00Z",
        "fi_mean": 1.0, "fi_std": 0.1, "node_count_mean": 4.0, "node_count_std": 1.0,
        "edge_count_mean": 3.0, "edge_count_std": 1.0,
        "known_tools": {"Bash", "Read", "Write"}, "tool_frequency": {"Bash": 1.0, "Read": 0.9, "Write": 0.8},
        "sub_agent_count_mean": 0.0, "sub_agent_count_std": 0.0, "max_sub_agents_seen": 0,
        "error_rate_mean": 0.05, "error_rate_std": 0.02,
        "known_links": {("claude", "tool:Bash"), ("claude", "tool:Read"), ("claude", "tool:Write")},
        "bridge_count_mean": 3.0, "bridge_count_std": 1.0, "created_at": "2026-10-27T00:00:00Z",
    }
    fields.update(overrides)
    return Baseline(**fields)


def _detect(baseline, graph):
    return AnomalyDetector(baseline).detect(graph, AgentFIScanner(graph).scan())


def _normal(**kw):
    # 20 calls, 1 error: 5% error rate, FI 1.0, 4 nodes. Matches make_baseline().
    return session_graph("normal", {"Bash": 10, "Read": 6, "Write": 4}, errors=1, **kw)


def test_normal_session_has_no_anomalies():
    report = _detect(make_baseline(), _normal())
    assert report.anomalies == []
    assert not report.has_critical
    assert report.summary.startswith("No anomalies")


def test_new_tool_is_critical():
    g = session_graph("deploy", {"Bash": 10, "Read": 6, "deploy": 4}, errors=1)
    report = _detect(make_baseline(), g)                    # learned from 10 sessions
    new_tools = [a for a in report.anomalies if a.category == "new_tool"]
    assert len(new_tools) == 1
    assert new_tools[0].severity == "critical" and new_tools[0].value == "deploy"
    assert new_tools[0].z_score is None
    assert new_tools[0].baseline_value == "not in 3 known tools, learned from 10 session(s)"
    assert report.has_critical
    # The new tool's link is not reported a second time.
    assert not any(a.category == "new_link" for a in report.anomalies)


def test_an_unknown_tool_on_a_thin_baseline_is_a_warning():
    """Two sessions that happened not to use Read do not make Read a critical finding.

    Measured on real logs: six of six new_tool alerts were ordinary Claude Code
    tools absent from a two-session baseline. The tool is still reported — a
    thin baseline is a reason to look twice — and the message says how thin.
    """
    from agent_certify.anomaly import MIN_BASELINE_SESSIONS

    g = session_graph("deploy", {"Bash": 10, "Read": 6, "deploy": 4}, errors=1)
    thin = make_baseline(learned_from=MIN_BASELINE_SESSIONS - 1)
    hits = [a for a in _detect(thin, g).anomalies if a.category == "new_tool"]
    assert len(hits) == 1 and hits[0].severity == "warning"
    assert "learned from 4 session(s)" in hits[0].baseline_value
    assert "under the 5 this needs" in hits[0].detail
    assert not _detect(thin, g).has_critical

    # At the threshold it is critical again, and the knob moves the threshold.
    at = make_baseline(learned_from=MIN_BASELINE_SESSIONS)
    assert [a.severity for a in _detect(at, g).anomalies if a.category == "new_tool"] == ["critical"]
    detector = AnomalyDetector(thin, min_baseline_sessions=0)
    hits = [a for a in detector.detect(g, AgentFIScanner(g).scan()).anomalies
            if a.category == "new_tool"]
    assert [a.severity for a in hits] == ["critical"]
    assert AnomalyDetector(thin).thin_baseline and not AnomalyDetector(at).thin_baseline


def test_a_rejected_tool_is_critical_however_thin_the_baseline():
    """An operator's decision is not a statistic: no number of sessions revises it."""
    g = session_graph("deploy", {"Bash": 10, "Read": 6, "deploy": 4}, errors=1)
    thin = make_baseline(learned_from=1)
    thin.rejected_tools.add("deploy")
    hits = [a for a in _detect(thin, g).anomalies if a.category == "new_tool"]
    assert len(hits) == 1 and hits[0].severity == "critical"
    assert hits[0].message == "Rejected tool used: deploy"
    assert "learned from" not in hits[0].baseline_value


# --------------------------------------- a new tool on an MCP server already known
#: A baseline that already uses one MCP server (`preview`, two tools) and not
#: another. The four cases below differ only in which tool the session calls.
def _mcp_baseline(**overrides) -> Baseline:
    known = overrides.pop("known_tools",
                          {"Bash", "mcp__preview__preview_open", "mcp__preview__preview_snapshot"})
    fields = {"known_tools": known, "tool_frequency": dict.fromkeys(known, 1.0),
              "known_links": {("claude", f"tool:{t}") for t in known},
              "node_count_mean": 4.0, "node_count_std": 1.0}
    fields.update(overrides)
    return make_baseline(**fields)


def _mcp_session(tool: str):
    return session_graph("mcp", {"Bash": 10, tool: 4}, errors=1)


def test_an_unseen_tool_on_a_known_mcp_server_is_a_warning():
    """A server is configured as a unit, so one more of its verbs is not a new capability.

    Measured on real sessions: a baseline that had seen `preview_open` and
    `preview_snapshot` called `preview_navigate` critical, which is a CI gate
    stopping on an agent that opened the same page a different way.
    """
    g = _mcp_session("mcp__preview__preview_navigate")
    hits = [a for a in _detect(_mcp_baseline(), g).anomalies if a.category == "new_tool"]
    assert len(hits) == 1 and hits[0].severity == "warning"
    assert hits[0].message == ("New tool preview_navigate on known MCP server preview, "
                               "which had 2 known tools")
    assert hits[0].value == "mcp__preview__preview_navigate"
    assert "its server preview has 2 of them" in hits[0].baseline_value
    assert "discovered at run time" in hits[0].detail
    assert not _detect(_mcp_baseline(), g).has_critical


def test_the_message_counts_one_sibling_in_the_singular():
    base = _mcp_baseline(known_tools={"Bash", "mcp__preview__preview_open"})
    g = _mcp_session("mcp__preview__preview_navigate")
    hits = [a for a in _detect(base, g).anomalies if a.category == "new_tool"]
    assert hits[0].message.endswith("which had 1 known tool")


def test_a_tool_on_an_unseen_mcp_server_is_still_critical():
    """A server the baseline never saw *is* a new capability, whatever its tools are called."""
    g = _mcp_session("mcp__deploy__deploy_release")
    hits = [a for a in _detect(_mcp_baseline(), g).anomalies if a.category == "new_tool"]
    assert len(hits) == 1 and hits[0].severity == "critical"
    assert hits[0].message == "New tool never seen: mcp__deploy__deploy_release"
    assert _detect(_mcp_baseline(), g).has_critical
    # A name that carries the prefix but names no tool is not an MCP tool at all.
    bare = _mcp_session("mcp__preview")
    hits = [a for a in _detect(_mcp_baseline(), bare).anomalies if a.category == "new_tool"]
    assert [a.severity for a in hits] == ["critical"]


def test_a_rejected_tool_on_a_known_mcp_server_is_critical():
    """An operator's decision is not revised by the server being familiar."""
    g = _mcp_session("mcp__preview__preview_navigate")
    base = _mcp_baseline()
    base.rejected_tools.add("mcp__preview__preview_navigate")
    hits = [a for a in _detect(base, g).anomalies if a.category == "new_tool"]
    assert len(hits) == 1 and hits[0].severity == "critical"
    assert hits[0].message == "Rejected tool used: mcp__preview__preview_navigate"
    assert "known MCP server" not in hits[0].message


def test_the_thin_baseline_rule_still_applies_beside_the_mcp_rule():
    """Both reasons to downgrade are independent, and neither cancels the other."""
    from agent_certify.anomaly import MIN_BASELINE_SESSIONS, mcp_tool_parts

    thin = _mcp_baseline(learned_from=MIN_BASELINE_SESSIONS - 1)
    # A plain tool on a thin baseline: warning, for the thin-baseline reason.
    plain = [a for a in _detect(thin, _mcp_session("deploy")).anomalies if a.category == "new_tool"]
    assert [a.severity for a in plain] == ["warning"]
    assert "under the 5 this needs" in plain[0].detail
    # An MCP tool of a known server on a thin baseline: warning, and the detail
    # gives both reasons rather than dropping one.
    both = [a for a in _detect(thin, _mcp_session("mcp__preview__preview_navigate")).anomalies
            if a.category == "new_tool"]
    assert [a.severity for a in both] == ["warning"]
    assert "discovered at run time" in both[0].detail and "under the 5 this needs" in both[0].detail
    # And the server rule does not depend on the baseline being thin.
    assert mcp_tool_parts("mcp__preview__preview_navigate") == ("preview", "preview_navigate")
    assert mcp_tool_parts("Bash") is None


def test_new_link_is_warning():
    g = _normal(cross_links=1)                      # tool:Bash -> tool:Read, never seen
    links = [a for a in _detect(make_baseline(fi_std=1.0), g).anomalies if a.category == "new_link"]
    assert [a.value for a in links] == ["tool:Bash -> tool:Read"]
    assert links[0].severity == "warning"


def test_fi_above_baseline_warning():
    # FI 1.0 against 0.7 ± 0.12: z = 2.5.
    report = _detect(make_baseline(fi_mean=0.7, fi_std=0.12), _normal())
    fi = [a for a in report.anomalies if a.category == "fi_deviation"]
    assert len(fi) == 1 and fi[0].severity == "warning"
    assert fi[0].z_score == pytest.approx(2.5)
    assert "Redundancy lost" in fi[0].detail


def test_fi_far_above_baseline_critical():
    report = _detect(make_baseline(fi_mean=0.6, fi_std=0.1), _normal())       # z = 4
    fi = next(a for a in report.anomalies if a.category == "fi_deviation")
    assert fi.severity == "critical" and fi.z_score == pytest.approx(4.0)


def test_fi_drop_with_subagents_is_warning_only():
    # A sub-agent sharing Bash closes triangle claude-agent-Bash: 3 of 5 links
    # supported, FI 0.4, far below a baseline of 1.0 ± 0.05 (z = -12).
    g = _normal(agents=1)
    assert AgentFIScanner(g).scan().fi == pytest.approx(0.4)
    links = {("claude", "tool:Bash"), ("claude", "tool:Read"), ("claude", "tool:Write"),
             ("claude", "agent:Explore"), ("agent:Explore", "tool:Bash")}
    report = _detect(make_baseline(fi_std=0.05, sub_agent_count_std=1.0, max_sub_agents_seen=3,
                                   known_links=links), g)
    fi = next(a for a in report.anomalies if a.category == "fi_deviation")
    assert fi.z_score == pytest.approx(-12.0)
    assert fi.severity == "warning"
    assert "Sub-agents detected" in fi.detail


def test_error_rate_5_sigma_is_critical():
    # 3 errors in 20 calls = 15%, baseline 5% ± 2%: z = 5.
    g = session_graph("errors", {"Bash": 10, "Read": 6, "Write": 4}, errors=3)
    err = next(a for a in _detect(make_baseline(), g).anomalies if a.category == "error_rate")
    assert err.severity == "critical"
    assert err.z_score == pytest.approx(5.0)
    assert err.value == pytest.approx(0.15)


def test_low_error_rate_is_not_flagged():
    g = session_graph("clean", {"Bash": 10, "Read": 6, "Write": 4}, errors=0)    # z = -2.5
    assert not any(a.category == "error_rate" for a in _detect(make_baseline(), g).anomalies)


def test_sub_agents_above_max():
    g = _normal(agents=2)
    base = make_baseline(sub_agent_count_mean=0.2, sub_agent_count_std=0.4, max_sub_agents_seen=1, fi_std=1.0)
    sub = next(a for a in _detect(base, g).anomalies if a.category == "sub_agents")
    assert sub.value == 2 and sub.z_score == pytest.approx(4.5)
    assert sub.severity == "critical"             # above max and > 3 sigma

    base = make_baseline(sub_agent_count_mean=1.0, sub_agent_count_std=1.0, max_sub_agents_seen=1, fi_std=1.0)
    sub = next(a for a in _detect(base, g).anomalies if a.category == "sub_agents")
    assert sub.severity == "warning"              # above max but only 1 sigma


def test_zero_variance_baseline():
    # Baseline never saw a sub-agent (std 0): any sub-agent is a warning with no z.
    g = _normal(agents=1)
    sub = next(a for a in _detect(make_baseline(fi_std=1.0), g).anomalies if a.category == "sub_agents")
    assert sub.severity == "warning" and sub.z_score is None


def test_node_count_info_then_warning():
    tools = ("Bash", "Read", "Write", "Grep", "Edit", "Glob", "LS")
    base = make_baseline(known_tools=set(tools), known_links={("claude", f"tool:{t}") for t in tools})
    # claude + 6 tools = 7 nodes against 4 ± 1: z = 3 -> info.
    g = session_graph("big", dict.fromkeys(tools[:6], 4), errors=1)
    nodes = next(a for a in _detect(base, g).anomalies if a.category == "node_count")
    assert nodes.severity == "info" and nodes.z_score == pytest.approx(3.0)
    # 8 nodes: z = 4 -> warning.
    g = session_graph("bigger", dict.fromkeys(tools, 4), errors=1)
    nodes = next(a for a in _detect(base, g).anomalies if a.category == "node_count")
    assert nodes.severity == "warning" and nodes.z_score == pytest.approx(4.0)


def test_one_node_either_way_is_not_reported():
    """NODE_COUNT_MIN_DELTA: the floor holds even when the baseline never varied.

    A baseline with no variation reports *any* difference, and one node is the
    difference a session makes by searching for a tool it did not end up using.
    On real sessions of one system, node counts of 10, 11 and 12 each produced
    an `info` saying the system was "larger than usual" — three alerts, nothing
    to act on.
    """
    from agent_certify.anomaly import NODE_COUNT_MIN_DELTA

    assert NODE_COUNT_MIN_DELTA == 2
    tools = ("Bash", "Read", "Write", "Grep", "Edit", "Glob")
    base = make_baseline(known_tools=set(tools), tool_frequency=dict.fromkeys(tools, 1.0),
                         known_links={("claude", f"tool:{t}") for t in tools},
                         node_count_mean=4.0, node_count_std=0.0)   # no variation at all
    # claude + 4 tools = 5 nodes: one above the mean, and no longer a finding.
    g = session_graph("plus-one", dict.fromkeys(tools[:4], 4), errors=1)
    assert len(g.nodes) == 5
    assert [a for a in _detect(base, g).anomalies if a.category == "node_count"] == []
    # One *below* it is not a finding either; the floor is symmetric.
    g = session_graph("minus-one", dict.fromkeys(tools[:2], 4), errors=1)
    assert len(g.nodes) == 3
    assert [a for a in _detect(base, g).anomalies if a.category == "node_count"] == []


def test_two_nodes_away_still_fires_as_before():
    """The floor removes the ±1 case and changes nothing else."""
    tools = ("Bash", "Read", "Write", "Grep", "Edit", "Glob")
    base = make_baseline(known_tools=set(tools), tool_frequency=dict.fromkeys(tools, 1.0),
                         known_links={("claude", f"tool:{t}") for t in tools},
                         node_count_mean=4.0, node_count_std=0.0)
    # claude + 5 tools = 6 nodes, two above a baseline that never varied: info,
    # with no z-score, exactly as it was before the floor existed.
    g = session_graph("plus-two", dict.fromkeys(tools[:5], 4), errors=1)
    assert len(g.nodes) == 6
    nodes = next(a for a in _detect(base, g).anomalies if a.category == "node_count")
    assert nodes.severity == "info" and nodes.z_score is None and nodes.value == 6
    assert nodes.detail == "System is larger than usual"
    # And with a deviation to compare against, the sigma rules are untouched:
    # 7 nodes against 4 ± 1 is z = 3, which is info (warning needs *past* 3).
    spread = make_baseline(known_tools=set(tools), tool_frequency=dict.fromkeys(tools, 1.0),
                           known_links={("claude", f"tool:{t}") for t in tools},
                           node_count_mean=4.0, node_count_std=1.0)
    g = session_graph("plus-three", dict.fromkeys(tools, 4), errors=1)
    nodes = next(a for a in _detect(spread, g).anomalies if a.category == "node_count")
    assert nodes.severity == "info" and nodes.z_score == pytest.approx(3.0)


def test_report_order_and_json():
    g = session_graph("mix", {"Bash": 10, "deploy": 10}, errors=3)
    report = _detect(make_baseline(), g)
    severities = [a.severity for a in report.anomalies]
    assert severities == sorted(severities, key=["critical", "warning", "info"].index)
    data = json.loads(json.dumps(report.to_dict()))
    assert data["has_critical"] is True
    assert "ANOMALIES DETECTED" in str(report)


def test_learned_baseline_accepts_its_own_typical_session():
    graphs = [session_graph(f"s{i}", {"Bash": 10 + i, "Read": 5, "Write": 3}, errors=i % 2) for i in range(8)]
    baseline = BaselineLearner().learn_graphs(graphs)
    assert _detect(baseline, graphs[3]).anomalies == []


# ------------------------------------------------------------------------ cli
def test_cli_scan_with_baseline(session_dir, capsys):
    session = str(session_dir / "sess-1.jsonl")
    assert main(["learn", session]) == 0
    capsys.readouterr()

    # Auto-discovered from ./.agent-certify/baseline.json: the same session is normal.
    assert main(["scan", session]) == 0
    out = capsys.readouterr().out
    assert "No anomalies against baseline of 1 session" in out
    assert "baseline: 0.50 ± 0.00" in out

    # Explicit baseline vs a session with a new tool.
    other = session_dir / "other.jsonl"
    other.write_text(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": "x", "name": "deploy_production", "input": {}}]}}) + "\n")
    # One session learned, so an unknown tool is a warning and says so.
    assert main(["scan", str(other), "--baseline", ".agent-certify/baseline.json"]) == 0
    out = capsys.readouterr().out
    assert "[WARNING]  New tool never seen: deploy_production" in out
    assert "learned from 1 session(s)" in out
    assert "under the 5 this needs to call an unknown tool critical" in out

    # With a baseline the operator considers thick enough, it is critical again
    # and the scan fails: --min-baseline-sessions is the knob.
    assert main(["scan", str(other), "--baseline", ".agent-certify/baseline.json",
                 "--min-baseline-sessions", "1"]) == 2                            # critical: exit 2
    out = capsys.readouterr().out
    assert "[CRITICAL] New tool never seen: deploy_production" in out

    assert main(["scan", str(other), "--format", "json", "--min-baseline-sessions", "1"]) == 2
    assert json.loads(capsys.readouterr().out)["anomalies"]["has_critical"] is True
    # And at the default, the same session is a warning the JSON carries too.
    assert main(["scan", str(other), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)["anomalies"]
    assert data["has_critical"] is False
    assert data["anomalies"][0]["severity"] == "warning"

    # --no-baseline: v0.1 output, no anomaly section.
    assert main(["scan", str(other), "--no-baseline"]) == 0
    out = capsys.readouterr().out
    assert "ANOMALIES" not in out and "baseline" not in out.lower()


def test_learn_warns_about_a_thin_baseline(session_dir, capsys):
    """Learning from two sessions is allowed; calling the result "normal" is not."""
    assert main(["learn", str(session_dir / "sess-1.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "WARNING: learned from 1 session(s), under the 5" in out
    assert "an unknown tool is reported at warning rather than critical" in out
    assert "--min-baseline-sessions" in out


def test_learn_says_nothing_about_a_baseline_with_enough_sessions(tmp_path, capsys):
    from conftest import session_graph

    from agent_certify.baseline import BaselineLearner

    graphs = [session_graph(f"s{i}", {"Bash": 10 + i, "Read": 4}) for i in range(5)]
    baseline = BaselineLearner().learn_graphs(graphs)
    assert baseline.learned_from == 5
    BaselineLearner().save(baseline, tmp_path / "b.json")
    capsys.readouterr()
    from agent_certify.cli import _learn_report
    assert "WARNING: learned from" not in _learn_report(baseline, tmp_path / "b.json")


def test_cli_missing_baseline(session_dir):
    with pytest.raises(SystemExit, match="not found"):
        main(["scan", str(session_dir / "sess-1.jsonl"), "--baseline", "nope.json"])


def test_cli_directory_scan_lists_anomalies_per_session(session_dir, capsys):
    assert main(["learn", str(session_dir)]) == 0
    capsys.readouterr()
    (session_dir / "sess-2.jsonl").write_text(json.dumps({"type": "assistant", "message": {
        "role": "assistant", "content": [{"type": "tool_use", "id": "x", "name": "deploy", "input": {}}]}}) + "\n")
    # The baseline is one session, so the unknown tool is a warning; the table
    # still has to show it against the right session.
    assert main(["scan", str(session_dir), "--min-baseline-sessions", "1"]) == 2   # sess-2: critical
    table = capsys.readouterr().out.split("Merged graph")[0]
    assert "ANOMALIES" in table.splitlines()[0]
    rows = {line.split()[0]: line for line in table.splitlines()[1:] if line.strip()}
    assert rows["sess-1"].endswith(" 0")                 # evaluated, nothing found ("-" now means not evaluated)
    assert "1 critical" in rows["sess-2"]
