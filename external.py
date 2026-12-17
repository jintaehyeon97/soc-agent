"""공개 데이터(SR-BH 2020)의 요청을 이 작품의 이벤트 형식으로 바꿔서 판단을 재 본다.

원본 CSV는 저장소에 넣지 않는다. Harvard Dataverse에서 "SR-BH 2020 multi-label dataset"을 받아
data/data_capec_multilabel.csv로 둔다. 실제 공격 구문이 들어 있으므로 변환한 이벤트(data/external/)와
건별 기록(records/external/)도 올리지 않고, 집계(records/srbh_summary_*.json)만 올린다.

    python external.py make                  # 240건을 뽑아 이벤트로 바꾼다 (--n 1000으로 더 크게)
    python external.py run --judge agent     # 처리하고 라벨과 비교한다 (--n 1000, 멈췄으면 --resume)

이 데이터로 볼 수 있는 것은 "공격 시도인가"까지다. 요청이 실제로 통했는지에 대한 정답은 없다.
출발지가 전부 같은 주소로 가려져 있어서, 이벤트마다 다른 문서용 주소를 붙이고 한 건씩 따로 본다.
"""
import argparse, collections, csv, datetime as dt, json, pathlib, random, time

ROOT = pathlib.Path(__file__).parent
CSV = ROOT / "data/data_capec_multilabel.csv"
OUT = ROOT / "data/external"
NORMAL = "000"

def name(n):
    """표본 크기별 파일 이름. 처음 잰 240건은 srbh, 그 밖에는 srbh1000처럼 건수를 붙인다."""
    return "srbh" if n == 240 else f"srbh{n}"

def strata(row, labels):
    """표본을 고르게 뽑으려고 나누는 칸. 정상은 질의가 있는지로, 공격은 유형과 응답으로 나눈다."""
    ok = "2xx3xx" if row["response_http_status_code"][:1] in ("2", "3") else "4xx5xx"
    if labels == [NORMAL]:
        return ("normal", "query" if "?" in row["request_http_request"] else "plain")
    return ("attack", labels[0], ok)

def make(n, seed):
    csv.field_size_limit(10 ** 9)
    r = random.Random(seed)
    CAP = max(150, n)
    pools, seen = collections.defaultdict(list), collections.Counter()
    with open(CSV, newline="", encoding="utf-8", errors="replace") as f:
        rd = csv.DictReader(f)
        lab_cols = [c for c in rd.fieldnames if c[:3].strip().isdigit()]
        for row in rd:
            if row.get("request_body") or not row.get("response_http_status_code") or len(row["request_http_request"]) > 600:
                continue        # 본문이 있는 요청은 로그 한 줄로 옮길 수 없어서 뺀다
            labels = [c.split(" - ")[0].strip() for c in lab_cols if row[c] == "1"]
            if not labels: continue
            k = strata(row, labels); seen[k] += 1
            keep = {x: row[x] for x in ("request_http_method", "request_http_request", "request_user_agent", "response_http_status_code", "response_content_length")}
            keep["labels"] = labels
            if len(pools[k]) < CAP: pools[k].append(keep)          # 칸마다 CAP건까지 고르게 남긴다(저수지 표본)
            elif r.random() < CAP / seen[k]: pools[k][r.randrange(CAP)] = keep
    half = n // 2
    picks = r.sample(pools[("normal", "query")], min(half * 2 // 3, len(pools[("normal", "query")])))
    picks += r.sample(pools[("normal", "plain")], min(half - len(picks), len(pools[("normal", "plain")])))
    akeys = sorted(k for k in pools if k[0] == "attack")
    per, attacks = half // len(akeys) + 1, []
    for k in akeys: attacks += r.sample(pools[k], min(per, len(pools[k])))
    r.shuffle(attacks); picks += attacks[:half]
    r.shuffle(picks)
    events, truth = [], {}
    for i, p in enumerate(picks, 1):
        # 건마다 다른 문서용 주소. 240건 표본은 처음 만든 방식 그대로 두고, 더 큰 표본은 시험용 대역(198.18.0.0/15)을 쓴다
        ip = f"198.51.100.{i + 10}" if n == 240 else f"198.18.{i // 250}.{i % 250 + 1}"
        ts = (dt.datetime(2026, 12, 22, 9) + dt.timedelta(hours=i // 30, minutes=(i % 30) * 2)).isoformat(timespec="minutes")
        st, size = p["response_http_status_code"], p["response_content_length"]
        uri = p["request_http_request"]
        line = f'{ip} "{p["request_http_method"]} {uri}" {st} {size + " " if size else ""}"{p["request_user_agent"][:80]}"'
        eid = f"X{i:03d}" if n == 240 else f"X{i:04d}"
        events.append({"id": eid, "ts": ts, "type": "detection", "customer": "누리통신", "device": "WAF",
                       "rule": "WAF_CRS", "src_ip": ip, "uri": uri, "statuses": {st: 1}, "count": 1, "raw": [line]})
        truth[eid] = {"label": "normal" if p["labels"] == [NORMAL] else "attack", "capec": p["labels"], "status": st, "size": size}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name(n)}.json").write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / f"{name(n)}_truth.json").write_text(json.dumps(truth, ensure_ascii=False, indent=1), encoding="utf-8")
    c = collections.Counter((t["label"], "2xx3xx" if t["status"][:1] in "23" else "4xx5xx") for t in truth.values())
    print(f"{len(events)}건을 뽑았다: {dict(c)}")

def said(rec):
    """모델의 답을 한 낱말로. 규칙에서 끝난 건은 RULE."""
    return rec.get("verdict") or "RULE"

def run(judge, n, resume):
    from soc import store, pipeline
    nm = name(n)
    events = json.loads((OUT / f"{nm}.json").read_text(encoding="utf-8")); truth = json.loads((OUT / f"{nm}_truth.json").read_text(encoding="utf-8"))
    keep = ROOT / "records/external"; keep.mkdir(parents=True, exist_ok=True)
    rows, t0 = [], time.time()
    if resume and (keep / f"{nm}_{judge}.json").exists():      # 멈춘 곳부터 잇는다. state/도 멈춘 때 그대로여야 한다
        rows = json.loads((keep / f"{nm}_{judge}.json").read_text(encoding="utf-8"))
        print(f"  앞서 처리한 {len(rows)}건은 그대로 두고 이어서 한다")
    else:
        store.reset()
    done = len(rows)
    for i, ev in enumerate(events, 1):
        if i <= done: continue
        try:
            rows.append(pipeline.process(ev, judge, None))
        except (Exception, KeyboardInterrupt) as e:
            print(f"{ev['id']}에서 중단: {type(e).__name__}: {str(e)[:200]}"); break
        if judge == "agent" and i % 10 == 0:
            el = time.time() - t0
            print(f"  {i:>4}/{len(events)}건 · {el / 60:4.1f}분 지남 · 남은 시간 약 {el / (i - done) * (len(events) - i) / 60:.0f}분 · 모델 호출 {sum(r['llm_calls'] for r in rows)}회", flush=True)
        if i % 50 == 0:      # 길게 도는 실행이라 중간에도 저장해 둔다
            (keep / f"{nm}_{judge}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    (keep / f"{nm}_{judge}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    T = lambda r: truth[r["event"]]
    grp = lambda r: "정상" if T(r)["label"] == "normal" else ("공격, 응답 2xx·3xx" if T(r)["status"][:1] in "23" else "공격, 응답 4xx·5xx")
    table = collections.defaultdict(collections.Counter); acts = collections.defaultdict(collections.Counter); by = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        table[grp(r)][said(r)] += 1
        acts[grp(r)]["차단 요청" if r["action"] == "ask_approval" else "참고 알림" if r.get("level") else "알림" if r["action"] == "notify" else "기록만"] += 1
        if T(r)["label"] == "attack":
            for c in T(r)["capec"]:
                by[c][0] += 1; by[c][1] += said(r) != "BENIGN"
    print(f"[SR-BH 2020 / {judge}] {len(rows)}건")
    for g in ("정상", "공격, 응답 4xx·5xx", "공격, 응답 2xx·3xx"):
        print(f"  {g:<18} {sum(table[g].values()):>3}건  모델의 답 {dict(table[g])}  처리 {dict(acts[g])}")
    normal, attack = table["정상"], collections.Counter(); [attack.update(table[g]) for g in table if g != "정상"]
    print(f"  정상 요청을 공격 시도로 본 것: {sum(normal.values()) - normal['BENIGN']}건 / {sum(normal.values())}건")
    print(f"  공격 요청을 정상으로 본 것: {attack['BENIGN']}건 / {sum(attack.values())}건")
    print("  공격 유형별로 공격 시도로 알아본 것: " + ", ".join(f"{c} {ok}/{n}" for c, (n, ok) in sorted(by.items())))
    summary = {"data": "SR-BH 2020 multi-label dataset", "judge": judge, "events": len(rows), "llm_calls": sum(r["llm_calls"] for r in rows),
               "verdict_by_group": {g: dict(c) for g, c in table.items()}, "action_by_group": {g: dict(c) for g, c in acts.items()},
               "recognised_by_capec": {c: {"n": n, "not_benign": ok} for c, (n, ok) in sorted(by.items())}}
    (ROOT / f"records/{nm}_summary_{judge}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  건별 기록: records/external/{nm}_{judge}.json (저장소에 올리지 않음) · 집계: records/{nm}_summary_{judge}.json")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["make", "run"])
    ap.add_argument("--n", type=int, default=240)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--judge", choices=["offline", "agent"], default="offline")
    ap.add_argument("--resume", action="store_true", help="멈춘 곳부터 이어서 한다")
    a = ap.parse_args()
    make(a.n, a.seed) if a.cmd == "make" else run(a.judge, a.n, a.resume)
