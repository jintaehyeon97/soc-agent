"""다시 물었을 때 몇 번 이상 같은 답이 나와야 모델을 믿을지 정한다.

    python simulate.py --seed 1 ; python simulate.py --seed 2
    python run.py sim --set sim1 --judge agent --votes 4        보정용 (정답을 써서 기준선을 정한다)
    python run.py sim --set sim2 --judge agent --votes 4        시험용 (기준선을 정할 때 보지 않는다)
    python calibrate.py --calib sim1 --test sim2 --alpha 0.1

대상은 모델이 침해가 아니라고(BENIGN, BLOCKED_BY_DEVICE) 분류한 건이다.
실제로는 침해로 이어진 공격이었다면 그 건은 틀린 것이다. 침해됐다고 분류한 건은 어차피 요원이 승인 단계에서 본다.
"""
import argparse, json, pathlib
from soc import confidence

R = pathlib.Path(__file__).parent
def load(name, judge, votes):
    rows = json.loads((R / f"records/sim/{name}_{judge}_v{votes}.json").read_text(encoding="utf-8"))
    truth = json.loads((R / f"data/events/{name}_truth.json").read_text(encoding="utf-8"))
    return [(r["agreement"], truth[r["event"]]["kind"] == "exploited", r["event"]) for r in rows if "agreement" in r and "NO_ANSWER" not in r["votes"]]

def show(items, lam, label):
    acc = [bad for s, bad, _ in items if s >= lam]; out = [bad for s, bad, _ in items if s < lam]
    rate = sum(acc) / len(acc) if acc else 0.0
    print(f"  {label}: 모델에 맡긴 {len(acc)}건 중 오류 {sum(acc)}건 ({rate:.1%}), 요원에게 넘긴 {len(out)}건 중 실제 오류 {sum(out)}건")
    return {"맡긴 건": len(acc), "오류": sum(acc), "오류율": round(rate, 4), "넘긴 건": len(out), "넘긴 건 중 오류": sum(out)}

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--calib", required=True); ap.add_argument("--test"); ap.add_argument("--judge", default="agent")
    ap.add_argument("--votes", type=int, default=4); ap.add_argument("--alpha", type=float, default=0.1); ap.add_argument("--delta", type=float, default=0.1)
    a = ap.parse_args()
    cal = load(a.calib, a.judge, a.votes)
    lam, table = confidence.calibrate([(s, bad) for s, bad, _ in cal], a.alpha, a.delta)
    print(f"보정 세트 {a.calib}: 침해가 아니라고 분류한 {len(cal)}건, 그중 실제로는 침해로 이어진 공격 {sum(b for _, b, _ in cal)}건")
    print(f"목표: 모델에 맡긴 건의 오류율 {a.alpha:.0%} 이하 (이 보장이 틀릴 확률 {a.delta:.0%} 이하)")
    for t in table: print("  ", t)
    out = {"calib": a.calib, "alpha": a.alpha, "delta": a.delta, "votes": a.votes, "table": table, "min_agreement": lam}
    if lam is None:
        print("결과: 통과한 기준선이 없다. 이 목표로는 모델에 맡길 수 있는 건이 없고, 전부 요원에게 넘겨야 한다.")
    else:
        print(f"결과: 기준선 {lam} (처음 판단을 포함한 {a.votes + 1}번 중 {round(lam * (a.votes + 1))}번 이상 같은 답)")
        out["보정 세트"] = show(cal, lam, "보정 세트")
        out["다시 묻지 않을 때(보정 세트)"] = show(cal, 0, "다시 묻지 않을 때")
        if a.test:
            te = load(a.test, a.judge, a.votes)
            print(f"시험 세트 {a.test}: 침해가 아니라고 분류한 {len(te)}건, 그중 실제로는 침해로 이어진 공격 {sum(b for _, b, _ in te)}건")
            out["시험 세트"] = show(te, lam, "시험 세트")
            out["다시 묻지 않을 때(시험 세트)"] = show(te, 0, "다시 묻지 않을 때")
            n, e = out["시험 세트"]["맡긴 건"], out["시험 세트"]["오류"]
            print(f"  시험 세트 오류율의 상한(같은 신뢰 수준): {confidence.upper_bound(e, n, a.delta):.1%}")
        print(f"적용: data/seed/profile.json의 preference에 \"votes\": {a.votes}, \"min_agreement\": {lam}")
    (R / "records/sim/calibration.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
