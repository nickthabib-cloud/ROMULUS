"""The incident graph's work grows with the findings and links it is given, not with their product: most incidents
are one or two findings, so a mission-scale hunt has about as many incidents as findings, and each incident must read
only its own edges and links. Measured as executed lines of the graph module, never as time."""
from __future__ import annotations

import sys

from romulus.report import incidents
from romulus.report.incidents import build_incident_graph
from tests.test_incident_grouping import _finding, _link, _Repo

GROUPING_RULE = "host.interpreter_external_connection"


def _case(pairs: int):
    """`pairs` incidents of two findings each (an aggregate joined to the direct finding its observed link reaches),
    and an inferred link from each incident to the next one, which never joins them."""
    findings, links = [], []
    for index in range(pairs):
        direct, grouped = f"D{index:05d}", f"G{index:05d}"
        findings.append(_finding(direct, [f"d{index}"], second=index % 10))
        findings.append(_finding(grouped, [f"g{index}"], rule=GROUPING_RULE, second=index % 10))
        links.append(_link(f"L{index:05d}", grouped, [f"d{index}"]))
        links.append(_link(f"H{index:05d}", direct, [f"d{(index + 1) % pairs}"], strength="inferred",
                           link_type="account"))
    return _Repo(links), findings


def _lines(pairs: int) -> tuple[int, dict]:
    repo, findings = _case(pairs)
    target = incidents.__file__
    count = 0

    def tracer(frame, event, _arg):
        nonlocal count
        if frame.f_code.co_filename != target:
            return None
        if event == "line":
            count += 1
        return tracer

    sys.settrace(tracer)
    try:
        graph = build_incident_graph(repo, "h", findings)
    finally:
        sys.settrace(None)
    return count, graph


def test_the_incident_graph_does_linear_work_in_findings_and_links():
    small, graph = _lines(150)
    assert len(graph["incidents"]) == 150
    assert all(len(incident["finding_ids"]) == 2 for incident in graph["incidents"])
    assert all(incident["observed_edges"] == 1 and incident["inferred_edges"] == 1 for incident in graph["incidents"])
    large, graph = _lines(600)
    assert len(graph["incidents"]) == 600
    # four times the findings and links: about four times the work (sixteen when each incident read every edge)
    assert large < 5 * small, (small, large)
