"""Benchmark tables for aptforensic-lab. Run: PYTHONPATH=. python3 benchmarks/bench.py"""

from fractions import Fraction as F

from aptforensic_lab.core import (
    aurc,
    budget_to_halve,
    episode_metrics_random,
    expected_adjacent_pairs_random,
    expected_gap_repair_random,
    expected_retention_own,
    ladder_curves,
    order_errors_census,
    tactic_retention_random,
    value_attack_timeline,
    whitebox_classifier_event,
    whitebox_graph_chain,
)


def pct(x: F) -> str:
    return f"{float(x) * 100:6.2f}%"


def main() -> None:
    print("== 1. Granularity gap: 5 techniques x 4 events, r=2, 60 benign ==")
    print("loss(of log)  timeline  technique  tactic   (own-footprint deletion)")
    for loss in (F(1, 20), F(1, 10), F(1, 5), F(3, 10), F(2, 5)):
        total = 5 * 4 * 2 + 60
        deletions = min(int(loss * total), 40)
        m = episode_metrics_random([4] * 5, 2, 60, deletions, own_footprint=True)
        tac = tactic_retention_random([[4, 4], [4, 4], [4]], 2, 60, deletions,
                                      own_footprint=True)
        print(f"{pct(loss)}     {pct(m['timeline'])}  {pct(m['technique'])}  {pct(tac)}"
              f"   gap tech-timeline {pct(m['technique'] - m['timeline'])}")

    print("\n== 2. Knowledge ladder (technique coverage) + AURC ==")
    grid = [F(i, 20) for i in range(11)]
    curves = ladder_curves([4] * 5, 2, 60, grid)
    for name, curve in curves.items():
        print(f"{name:14s} AURC={float(aurc(grid, curve)):.4f}  "
              + " ".join(pct(c) for c in curve))
    areas = {k: aurc(grid, v) for k, v in curves.items()}
    print(f"increments: random->own {float(areas['random'] - areas['own']):.4f}, "
          f"own->value {float(areas['own'] - areas['value']):.4f}, "
          f"value->whitebox {float(areas['value'] - areas['whitebox_rule']):.4f}")

    print("\n== 3. Value ranking gain depends on redundancy skew (timeline) ==")
    for label, records in [
        ("uniform r=3 x20", [3] * 20),
        ("skew 1x10 + 5x10", [1] * 10 + [5] * 10),
        ("skew 1x15 + 9x5", [1] * 15 + [9] * 5),
    ]:
        attacker = sum(records)
        for deletions in (10, 20, 30):
            value = value_attack_timeline(records, deletions)
            own = sum(expected_retention_own(attacker, deletions, r)
                      for r in records) / len(records)
            print(f"{label:18s} del={deletions:2d}  own-random {pct(own)}  "
                  f"value {pct(value)}  extra damage {pct(own - value)}")

    print("\n== 4. Budget to halve: timeline vs technique vs signature ==")
    print(f"events r=2 x20: halve timeline needs {budget_to_halve([2] * 20)} deletions")
    print(f"techniques 4ev x r2: halve needs {budget_to_halve([8] * 5)} deletions")
    print(f"rule signatures x5: halve needs {budget_to_halve([1] * 5)} deletions")

    print("\n== 5. Redundancy sweep (own-footprint, 60 attacker records, del=30) ==")
    for r in (1, 2, 3, 4, 6, 10):
        print(f"r={r:2d}  event retention {pct(expected_retention_own(60, 30, r))}")

    print("\n== 6. Benign dilution shields random loss only ==")
    for benign in (0, 40, 160, 640):
        m = episode_metrics_random([4] * 5, 2, benign, 20)
        own = episode_metrics_random([4] * 5, 2, benign, 20, own_footprint=True)
        print(f"benign={benign:4d}  random timeline {pct(m['timeline'])}  "
              f"own timeline {pct(own['timeline'])}")

    print("\n== 7. Ordering census: deletion never inverts (6 events, r=2) ==")
    for deletions in (2, 4, 6, 8):
        c = order_errors_census(6, 2, deletions)
        print(f"del={deletions}  subsets={c['subsets']:5d}  inversions={c['inversions']}"
              f"  mean recovered={float(c['mean_recovered']):.3f}/6")

    print("\n== 8. Chain fragmentation (graph white-box, 41 events) ==")
    for deletions in (0, 2, 4, 8, 13, 20):
        out = whitebox_graph_chain(41, deletions)
        print(f"del={deletions:2d}  segments={out['segments']}  "
              f"largest share {pct(out['largest_share'])}  "
              f"adjacent pairs kept {pct(out['adjacent_pairs'])}")

    print("\n== 9. Adjacent pairs vs timeline vs gap repair (random loss) ==")
    for deletions in (10, 20, 30, 40):
        timeline = episode_metrics_random([10], 2, 40, deletions)["timeline"]
        pairs = expected_adjacent_pairs_random(10, 2, 40, deletions)
        repaired = expected_gap_repair_random(10, 2, 40, deletions)
        print(f"del={deletions:2d}  timeline {pct(timeline)}  pairs {pct(pairs)}  "
              f"gap-repaired {pct(repaired)}")

    print("\n== 10. Classifier white-box cost (20 events, threshold 1/2) ==")
    strong_counts = [1] * 5 + [2] * 5 + [4] * 5 + [8] * 5
    scores = [[F(9, 10)] * k + [F(1, 10)] * (8 - k) for k in strong_counts]
    for deletions in (5, 15, 35, 75):
        print(f"del={deletions:2d}  events still flagged "
              f"{pct(whitebox_classifier_event(scores, F(1, 2), deletions))}")


if __name__ == "__main__":
    main()
