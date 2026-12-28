import unittest
from fractions import Fraction as F

from aptforensic_lab.core import (
    aurc,
    budget_to_halve,
    chain_segments,
    episode_metrics_random,
    expected_adjacent_pairs_random,
    expected_gap_repair_random,
    expected_retention_own,
    expected_retention_random,
    gap_repair,
    ladder_curves,
    order_errors_census,
    order_errors_timestamp_edit,
    prob_all_deleted,
    tactic_retention_random,
    value_attack_technique,
    value_attack_timeline,
    whitebox_classifier_event,
    whitebox_graph_chain,
    whitebox_rule_technique,
)


class TestProbabilities(unittest.TestCase):
    def test_prob_all_deleted_edges(self):
        self.assertEqual(prob_all_deleted(10, 3, 2), F(0))   # budget too small
        self.assertEqual(prob_all_deleted(10, 3, 10), F(1))  # delete everything
        self.assertEqual(prob_all_deleted(10, 1, 5), F(1, 2))

    def test_prob_all_deleted_value(self):
        # C(7,2)/C(10,5) = 21/252 = 1/12
        self.assertEqual(prob_all_deleted(10, 3, 5), F(1, 12))

    def test_benign_dilution_shields_random_not_own(self):
        random = expected_retention_random(20, 80, 20, 2)
        own = expected_retention_own(20, 20, 2)
        self.assertGreater(random, own)
        self.assertEqual(own, F(0))  # budget covers all attacker records

    def test_redundancy_helps(self):
        vals = [expected_retention_own(60, 30, r) for r in (1, 2, 3, 6)]
        self.assertEqual(vals, sorted(vals))
        self.assertLess(vals[0], vals[-1])


class TestGranularity(unittest.TestCase):
    def test_technique_outlasts_timeline(self):
        m = episode_metrics_random([4] * 5, 2, 60, 20, own_footprint=True)
        self.assertGreater(m["technique"], m["timeline"])

    def test_tactic_outlasts_technique(self):
        tactics = [[4, 4], [4, 4], [4]]
        tac = tactic_retention_random(tactics, 2, 60, 20, own_footprint=True)
        tech = episode_metrics_random([4] * 5, 2, 60, 20, own_footprint=True)["technique"]
        self.assertGreater(tac, tech)

    def test_single_event_technique_gap_zero(self):
        m = episode_metrics_random([1] * 6, 2, 0, 4, own_footprint=True)
        self.assertEqual(m["technique"], m["timeline"])


class TestValueAttack(unittest.TestCase):
    def test_cheapest_first(self):
        # costs 1,1,4,4 budget 2 kills two events
        self.assertEqual(value_attack_timeline([1, 1, 4, 4], 2), F(1, 2))
        # uniform cost 2: budget 2 kills one
        self.assertEqual(value_attack_timeline([2, 2, 2, 2], 2), F(3, 4))

    def test_value_beats_own_random_expectation(self):
        records = [1] * 10 + [5] * 10
        attacker = sum(records)
        value = value_attack_timeline(records, 10)
        own = sum(
            expected_retention_own(attacker, 10, r) for r in records
        ) / len(records)
        self.assertLess(value, own)

    def test_budget_to_halve(self):
        self.assertEqual(budget_to_halve([1, 1, 4, 4]), 2)
        self.assertEqual(budget_to_halve([2, 2, 2, 2]), 4)

    def test_value_technique(self):
        self.assertEqual(value_attack_technique([1, 5, 5], 2, 2), F(2, 3))


class TestWhiteBox(unittest.TestCase):
    def test_rule_signature_kills_regardless_of_redundancy(self):
        self.assertEqual(whitebox_rule_technique(10, 3), F(7, 10))
        self.assertEqual(whitebox_rule_technique(10, 99), F(0))

    def test_classifier_cost_is_strong_record_count(self):
        scores = [[F(9, 10)] * 4, [F(9, 10)], [F(1, 10)] * 4]
        # event 3 invisible already; budget 1 hides event 2 only
        self.assertEqual(whitebox_classifier_event(scores, F(1, 2), 1), F(1, 3))
        # budget 5 hides both visible events
        self.assertEqual(whitebox_classifier_event(scores, F(1, 2), 5), F(0))

    def test_graph_chain_fragmentation(self):
        out = whitebox_graph_chain(21, 4)
        self.assertEqual(out["segments"], F(5))
        self.assertLess(out["largest_share"], F(1, 4))
        self.assertEqual(whitebox_graph_chain(21, 0)["adjacent_pairs"], F(1))

    def test_chain_segments(self):
        self.assertEqual(chain_segments(7, {2, 5}), [2, 2, 1])
        self.assertEqual(chain_segments(3, {0, 1, 2}), [])


class TestOrderingAndRepair(unittest.TestCase):
    def test_deletion_never_inverts_order_census(self):
        census = order_errors_census(6, 2, 4)
        self.assertEqual(census["inversions"], 0)
        self.assertGreater(census["subsets"], 0)
        # mean recovered matches the closed-form expectation
        expected = 6 * expected_retention_own(12, 4, 2)
        self.assertEqual(census["mean_recovered"], expected)

    def test_timestamp_edit_contrast(self):
        self.assertEqual(order_errors_timestamp_edit(10, 3), F(3, 45))

    def test_gap_repair_interior_only(self):
        out = gap_repair([True, False, True, False, False, True, False])
        self.assertEqual(out["before"], F(3, 7))
        self.assertEqual(out["after"], F(4, 7))  # only isolated gap repaired

    def test_expected_gap_repair_beats_plain(self):
        plain = episode_metrics_random([10], 2, 40, 20)["timeline"]
        repaired = expected_gap_repair_random(10, 2, 40, 20)
        self.assertGreater(repaired, plain)
        self.assertLessEqual(repaired, F(1))

    def test_adjacent_pairs_below_timeline(self):
        pairs = expected_adjacent_pairs_random(10, 2, 40, 20)
        timeline = episode_metrics_random([10], 2, 40, 20)["timeline"]
        self.assertLess(pairs, timeline)


class TestLadder(unittest.TestCase):
    def test_ladder_monotone_damage(self):
        grid = [F(i, 10) for i in range(6)]
        curves = ladder_curves([4] * 5, 2, 60, grid)
        for name, curve in curves.items():
            self.assertEqual(curve, sorted(curve, reverse=True), name)
        # at positive loss: random >= own >= value >= whitebox (technique)
        for i in range(1, len(grid)):
            self.assertGreaterEqual(curves["random"][i], curves["own"][i])
            self.assertGreaterEqual(curves["own"][i], curves["value"][i])
            self.assertGreaterEqual(curves["value"][i], curves["whitebox_rule"][i])

    def test_aurc_trapezoid(self):
        self.assertEqual(aurc([F(0), F(1)], [F(1), F(0)]), F(1, 2))
        self.assertEqual(aurc([F(0), F(1, 2), F(1)], [F(1), F(1), F(1)]), F(1))


if __name__ == "__main__":
    unittest.main()
