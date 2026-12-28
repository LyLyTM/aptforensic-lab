"""Exact toy model of APT forensic reconstruction under log deletion.

Inspired by (abstract only) arXiv:2612.38725, "Techniques Outlast
Timelines" (Rehman, Saqib, Anwar, submitted 23 Dec 2026). This module
does NOT reproduce that paper's dataset, methods, or measurements. It
formalises, with exact rational arithmetic, the mechanism the abstract
describes: an attacker who controls a host deletes endpoint records
under a budget, with a knowledge ladder

    random loss  <  own-footprint  <  value-ranked  <  white-box

and reconstruction quality is measured at three granularities
(timeline events, techniques, tactics) plus event ordering and
causal-chain completeness.

Model
-----
An episode is a sequence of events. Each event belongs to a technique,
each technique to a tactic, and each event emits ``r`` records
(redundancy). Benign records dilute the log. An event is recovered if
at least one of its records survives; a technique (tactic) is covered
if at least one of its events is recovered. Deletion never reorders
the surviving events, so ordering accuracy under pure deletion is 1.
"""

from fractions import Fraction
from itertools import combinations
from math import comb

F = Fraction


def _check_budget(total: int, deletions: int) -> None:
    if total < 0 or deletions < 0 or deletions > total:
        raise ValueError("need 0 <= deletions <= total")


def prob_all_deleted(total: int, target: int, deletions: int) -> Fraction:
    """P(all ``target`` specific records are among ``deletions`` deleted),
    deletion subset chosen uniformly from ``total`` records."""
    _check_budget(total, deletions)
    if target < 0 or target > total:
        raise ValueError("target out of range")
    if deletions < target:
        return F(0)
    return F(comb(total - target, deletions - target), comb(total, deletions))


def prob_none_survives(total: int, group: int, deletions: int) -> Fraction:
    """P(every record of a group of ``group`` records is deleted)."""
    return prob_all_deleted(total, group, deletions)


# ---------------------------------------------------------------- random / own

def expected_retention_random(
    attacker_records: int, benign_records: int, deletions: int, group: int
) -> Fraction:
    """Expected retention of one unit (event/technique/tactic) whose
    evidence is ``group`` attacker records, under uniform random deletion
    of ``deletions`` records from the whole log (attacker + benign)."""
    total = attacker_records + benign_records
    return 1 - prob_none_survives(total, group, deletions)


def expected_retention_own(attacker_records: int, deletions: int, group: int) -> Fraction:
    """Same, but the attacker deletes only its own traces: the deletion
    subset is uniform over attacker records only. Benign dilution no
    longer shields the evidence."""
    return 1 - prob_none_survives(attacker_records, group, deletions)


def episode_metrics_random(
    events_per_technique: list[int],
    records_per_event: int,
    benign_records: int,
    deletions: int,
    *,
    own_footprint: bool = False,
) -> dict[str, Fraction]:
    """Expected timeline / technique retention for an episode.

    ``events_per_technique[i]`` = number of events of technique i.
    Timeline retention averages per-event recovery; technique coverage
    averages per-technique recovery (evidence = all its events' records).
    """
    attacker = sum(events_per_technique) * records_per_event
    if own_footprint:
        ev = expected_retention_own(attacker, deletions, records_per_event)
        tech = [
            expected_retention_own(attacker, deletions, m * records_per_event)
            for m in events_per_technique
        ]
    else:
        ev = expected_retention_random(attacker, benign_records, deletions, records_per_event)
        tech = [
            expected_retention_random(attacker, benign_records, deletions, m * records_per_event)
            for m in events_per_technique
        ]
    return {
        "timeline": ev,
        "technique": sum(tech, F(0)) / len(tech),
    }


def tactic_retention_random(
    techniques_per_tactic: list[list[int]],
    records_per_event: int,
    benign_records: int,
    deletions: int,
    *,
    own_footprint: bool = False,
) -> Fraction:
    """Expected tactic coverage; a tactic's evidence is every record of
    every event of every technique inside it."""
    flat = [m for tactic in techniques_per_tactic for m in tactic]
    attacker = sum(flat) * records_per_event
    vals = []
    for tactic in techniques_per_tactic:
        group = sum(tactic) * records_per_event
        if own_footprint:
            vals.append(expected_retention_own(attacker, deletions, group))
        else:
            vals.append(expected_retention_random(attacker, benign_records, deletions, group))
    return sum(vals, F(0)) / len(vals)


# ---------------------------------------------------------------- value-ranked

def value_attack_timeline(records_per_event: list[int], deletions: int) -> Fraction:
    """Optimal value-ranked deletion against the timeline: kill the
    cheapest events (fewest records) first. Returns timeline retention.
    Greedy is optimal here because every event is worth the same and
    killing one costs exactly its record count."""
    costs = sorted(records_per_event)
    killed, spent = 0, 0
    for c in costs:
        if spent + c <= deletions:
            spent += c
            killed += 1
        else:
            break
    return F(len(costs) - killed, len(costs))


def value_attack_technique(
    events_per_technique: list[int], records_per_event: int, deletions: int
) -> Fraction:
    """Optimal value-ranked deletion against technique coverage: erase
    whole techniques, cheapest (fewest total records) first."""
    costs = sorted(m * records_per_event for m in events_per_technique)
    killed, spent = 0, 0
    for c in costs:
        if spent + c <= deletions:
            spent += c
            killed += 1
        else:
            break
    return F(len(costs) - killed, len(costs))


def budget_to_halve(costs: list[int]) -> int:
    """Smallest deletion budget that destroys at least half the units,
    cheapest first."""
    need = (len(costs) + 1) // 2
    return sum(sorted(costs)[:need])


# ---------------------------------------------------------------- white-box

def whitebox_rule_technique(n_techniques: int, deletions: int) -> Fraction:
    """Rule-based correlator: each technique is detected only via one
    signature record. A white-box attacker deletes signatures first, so
    one deletion kills one whole technique regardless of redundancy."""
    killed = min(n_techniques, deletions)
    return F(n_techniques - killed, n_techniques)


def whitebox_classifier_event(
    scores_per_event: list[list[Fraction]], threshold: Fraction, deletions: int
) -> Fraction:
    """Learned per-record classifier: an event is flagged if any
    surviving record scores above ``threshold``. White-box deletion
    must remove *every* above-threshold record of an event to hide it;
    events with many strong records are expensive to hide."""
    costs = []
    for scores in scores_per_event:
        strong = sum(1 for s in scores if s > threshold)
        costs.append(strong if strong else 0)  # already invisible: cost 0
    visible = [c for c in costs if c > 0]
    if not visible:
        return F(0)
    killed, spent = 0, 0
    for c in sorted(visible):
        if spent + c <= deletions:
            spent += c
            killed += 1
        else:
            break
    return F(len(visible) - killed, len(scores_per_event))


def chain_segments(n_events: int, deleted_events: set[int]) -> list[int]:
    """Lengths of surviving contiguous runs after deleting events."""
    segments, run = [], 0
    for i in range(n_events):
        if i in deleted_events:
            if run:
                segments.append(run)
            run = 0
        else:
            run += 1
    if run:
        segments.append(run)
    return segments


def whitebox_graph_chain(n_events: int, deletions: int) -> dict[str, Fraction]:
    """Provenance-graph tracker: the attacker deletes bridge events to
    fragment the causal chain. Deleting every other event maximises the
    number of segments; the largest surviving segment shrinks fastest
    when deletions are spread evenly."""
    if deletions == 0:
        return {"segments": F(1), "largest_share": F(1), "adjacent_pairs": F(1)}
    # spread deletions evenly to minimise the largest surviving run
    positions = sorted({(i + 1) * n_events // (deletions + 1) for i in range(deletions)})
    segs = chain_segments(n_events, set(positions))
    pairs_total = n_events - 1
    pairs_kept = sum(s - 1 for s in segs)
    return {
        "segments": F(len(segs)),
        "largest_share": F(max(segs), n_events) if segs else F(0),
        "adjacent_pairs": F(pairs_kept, pairs_total) if pairs_total else F(1),
    }


def expected_adjacent_pairs_random(n_events: int, records_per_event: int,
                                   benign_records: int, deletions: int) -> Fraction:
    """Expected fraction of adjacent event pairs both recovered, under
    random deletion. A pair survives iff at least one record of each
    event survives (inclusion-exclusion over the two groups)."""
    attacker = n_events * records_per_event
    total = attacker + benign_records
    r = records_per_event
    p_one_lost = prob_none_survives(total, r, deletions)
    p_both_lost = prob_none_survives(total, 2 * r, deletions)
    return 1 - 2 * p_one_lost + p_both_lost


# ---------------------------------------------------------------- ordering

def order_errors_census(n_events: int, records_per_event: int, deletions: int) -> dict:
    """Enumerate every deletion subset of the attacker records and count
    ordering inversions among recovered events. Pure deletion preserves
    timestamps, so the count is identically zero; the census proves it
    for the small case instead of asserting it."""
    total = n_events * records_per_event
    subsets = 0
    inversions = 0
    recovered_total = 0
    for deleted in combinations(range(total), deletions):
        subsets += 1
        deleted_set = set(deleted)
        recovered = [
            e for e in range(n_events)
            if any(e * records_per_event + k not in deleted_set
                   for k in range(records_per_event))
        ]
        recovered_total += len(recovered)
        inversions += sum(
            1 for a, b in combinations(recovered, 2) if a > b
        )
    return {
        "subsets": subsets,
        "inversions": inversions,
        "mean_recovered": F(recovered_total, subsets) if subsets else F(0),
    }


def order_errors_timestamp_edit(n_events: int, edits: int) -> Fraction:
    """Contrast: if the attacker may *edit* timestamps instead of only
    deleting, swapping the timestamps of ``edits`` disjoint adjacent
    pairs creates exactly ``edits`` inversions out of C(n,2) pairs."""
    pairs = comb(n_events, 2)
    return F(edits, pairs) if pairs else F(0)


# ---------------------------------------------------------------- gap repair

def gap_repair(events: list[bool], max_gap: int = 1) -> dict[str, Fraction]:
    """Graph gap repair: a missing run of length <= ``max_gap`` flanked
    by surviving events is inferred. Returns timeline retention after
    repair. Repair cannot invent events at the ends of the chain."""
    n = len(events)
    repaired = list(events)
    i = 0
    while i < n:
        if events[i]:
            i += 1
            continue
        j = i
        while j < n and not events[j]:
            j += 1
        if i > 0 and j < n and (j - i) <= max_gap:
            for k in range(i, j):
                repaired[k] = True
        i = j
    return {
        "before": F(sum(events), n),
        "after": F(sum(repaired), n),
    }


def expected_gap_repair_random(n_events: int, records_per_event: int,
                               benign_records: int, deletions: int) -> Fraction:
    """Exact expected timeline retention after repairing isolated single
    missing events (both neighbours recovered), random deletion.
    Interior event e is recovered-or-repaired iff e survives, or e is
    lost while both neighbours survive. Endpoints cannot be repaired."""
    attacker = n_events * records_per_event
    total = attacker + benign_records
    r = records_per_event
    p_lost = prob_none_survives(total, r, deletions)
    # P(e lost and a given neighbour lost) and P(all three lost)
    p_two_lost = prob_none_survives(total, 2 * r, deletions)
    p_three_lost = prob_none_survives(total, 3 * r, deletions)
    p_repaired = p_lost - 2 * p_two_lost + p_three_lost
    interior = 1 - p_lost + p_repaired
    endpoint = 1 - p_lost
    if n_events == 1:
        return endpoint
    return (2 * endpoint + (n_events - 2) * interior) / n_events


# ---------------------------------------------------------------- resilience area

def aurc(loss_grid: list[Fraction], retention: list[Fraction]) -> Fraction:
    """Area under the resilience curve (trapezoid, exact)."""
    area = F(0)
    for (x0, y0), (x1, y1) in zip(zip(loss_grid, retention), zip(loss_grid[1:], retention[1:])):
        area += (x1 - x0) * (y0 + y1) / 2
    return area


def ladder_curves(
    events_per_technique: list[int],
    records_per_event: int,
    benign_records: int,
    loss_fractions: list[Fraction],
) -> dict[str, list[Fraction]]:
    """Technique-coverage retention along the knowledge ladder.
    Loss fraction is measured against the whole log (attacker+benign);
    each strategy spends the same absolute deletion budget."""
    attacker = sum(events_per_technique) * records_per_event
    total = attacker + benign_records
    curves: dict[str, list[Fraction]] = {
        "random": [], "own": [], "value": [], "whitebox_rule": [],
    }
    for frac in loss_fractions:
        deletions = int(frac * total)
        curves["random"].append(
            episode_metrics_random(events_per_technique, records_per_event,
                                   benign_records, deletions)["technique"])
        own_del = min(deletions, attacker)
        curves["own"].append(
            episode_metrics_random(events_per_technique, records_per_event,
                                   benign_records, own_del, own_footprint=True)["technique"])
        curves["value"].append(
            value_attack_technique(events_per_technique, records_per_event, own_del))
        curves["whitebox_rule"].append(
            whitebox_rule_technique(len(events_per_technique), own_del))
    return curves
