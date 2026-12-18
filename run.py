"""사용법
  python run.py demo                      핵심 장면 재생 (dev 16건, 사람의 승인·거절 포함)
  python run.py demo --set adv            주의보 장면 재생 (주의보 등록, 사전 승인, 정정으로 해제)
  python run.py eval --set test           정답과 비교해 정확도 출력 (dev, test, rel, rel_test)
  python run.py personalize               사용자 설정을 바꾸면 같은 이벤트의 행동이 달라지는지 확인
  python run.py sim --set sim1            생성기가 만든 하루치 이벤트를 처리하고 생성기의 정답과 비교 (먼저 python simulate.py --seed 1)
  python run.py live                      요원이 직접 답하는 실행. 차단 요청마다 멈춰서 승인, 거절, 보류를 묻는다
  --judge agent                           Deep Agents로 판단 (SOC_MODEL과 API 키 필요). 기본은 offline
"""
import argparse, json, os, pathlib, sys, time
from soc import store, pipeline
D = pathlib.Path(__file__).parent / "data/events"
load = lambda n: json.loads((D/f"{n}.json").read_text(encoding="utf-8"))

def replay(name, judge, show=True):
    store.reset()
    labels, rows = load(f"{name}_labels"), []
    for ev in load(name):
        try:
            r = pipeline.process(ev, judge, labels[ev["id"]]["human"])
        except Exception as e:      # 요청 한도 초과 등: 여기까지의 결과만 남기고 멈춘다
            m = str(e); i = m.find("Quota exceeded")
            print(f"{ev['id']}에서 중단: {type(e).__name__}: {m[i:i+260] if i >= 0 else m[:300]}")
            break
        rows.append((r, labels[ev["id"]]))
        if show or judge == "agent":
            print(f"{r['event']} {r['action']:<13}{r['reason_code']:<23}llm={r['llm_calls']} {r['result'] or ''}")
    return rows

def say(q):
    try:
        return input(q).strip().lower()
    except EOFError:        # 입력을 받을 수 없는 환경이면 보류로 둔다
        print(); return ""

def ask(ev, d):
    """차단 요청이 나오면 멈춰서 요원에게 묻는다. 답이 없거나 다른 글자를 넣으면 보류다."""
    st = ", ".join(f"{k} {v}건" for k, v in ev["statuses"].items())
    print(f"\n  ┌ 차단 요청 {ev['id']} · {ev['customer']} · {ev['rule']} · 출발지 {ev['src_ip']}")
    print(f"  │ 대상 {ev['uri']}")
    print(f"  │ 응답 {st}")
    for l in d["evidence"][:2]: print(f"  │ 근거 {l}")
    if pipeline.rules.internal(ev): print("  │ 주의 내부 출발지. 관계자의 테스트인지 확인한 뒤 승인할 것")
    print(f"  └ 보고서 초안: {store.OUT / ('report_' + ev['id'] + '.md')}")
    ans = {"a": "approve", "r": "reject"}.get(say("  승인(a) / 거절(r) / 보류(p) > ")[:1])
    if ans == "reject" and pipeline.rules.shape(ev) and say("  정상 요청이라서 거절했나요? 같은 요청이 또 오면 참고로만 알립니다 (y/n) > ")[:1] == "y":
        ans = "reject_fp"
    return ans

def live(name, judge):
    """요원이 직접 답하는 실행. 주의보 등록과 사전 승인도 요원이 정한다."""
    store.reset()
    names = {"silent": "기록만", "notify": "알림", "ask_approval": "차단 요청", "cancel": "정정", "prepare": "준비"}
    for ev in load(name):
        if ev["type"] == "advisory":
            print(f"\n  ┌ 주의보 {ev['name']} · {ev['customer']} {ev['prefix']} · {ev['until'].replace('T', ' ')}까지")
            print(f"  └ {'사전 승인: 해당하는 차단 요청을 ' + str(ev['max_auto']) + '건까지 묻지 않고 보냄' if ev['auto_block'] else '사전 승인 없음: 차단 요청은 건마다 물음'}")
            if say("  이대로 적용할까요? 예(y) / 아니오(n) > ")[:1] != "y":
                print(f"{ev['ts'][11:]} {ev['id']} 적용하지 않음"); continue
        r = pipeline.process(ev, judge, ask)
        why = r["evidence"][0] if r["evidence"] and r["action"] != "ask_approval" else ""
        print(f"{ev['ts'][11:]} {r['event']} {names[r['action']]:<6}{r['reason_code']:<23}{r['result'] or why[:70]}")
    print(f"\n결과물: {store.OUT}")

def simulate(name, judge, votes=0, min_agreement=0.0, resume=False, analyst=None, learn=True, carry=False, label=""):
    """생성기가 만든 하루치 이벤트를 처리하고, 생성기가 아는 정체와 비교한다. 승인은 하지 않고 대기로 둔다.
    votes를 주면 침해가 아니라고 분류한 건을 그만큼 다시 묻고 일치도를 기록한다."""
    keep = pathlib.Path(__file__).parent / "records/sim"; keep.mkdir(parents=True, exist_ok=True)
    tag = f"{name}_{judge}" + (f"_v{votes}" if votes else "") + (f"_m{min_agreement}" if min_agreement else "") + (f"_{analyst}" if analyst else "") + ("" if learn else "_nolearn") + ("_carry" if carry else "") + (f"_{label}" if label else "")
    truth, rows, evs, t0 = load(f"{name}_truth"), [], load(name), time.time()
    if resume and (keep / f"{tag}.json").exists():      # 멈춘 곳부터 잇는다. state/도 멈춘 때 그대로여야 한다
        rows = json.loads((keep / f"{tag}.json").read_text(encoding="utf-8"))
        print(f"  앞서 처리한 {len(rows)}건은 그대로 두고 {evs[len(rows)]['id'] if len(rows) < len(evs) else '끝'}부터 이어서 한다")
    else:
        kept = store.load("rejected_patterns") if carry and (store.STATE / "rejected_patterns.json").exists() else []
        store.reset(); store.save("rejected_patterns", kept)      # 앞선 날에 거절해서 기억한 요청을 이어받는 경우
        if kept: print(f"  앞선 실행에서 기억한 요청 {len(kept)}건을 이어받음")
        prof = store.load("profile"); prof["preference"].update(votes=votes, min_agreement=min_agreement, learn_rejects=learn); store.save("profile", prof)
    # 정답을 아는 요원: 차단할 일이면 승인하고 아니면 거절한다. 거절을 기억하는 기능을 재려고 쓴다.
    verdict = {"exploited": "approve", "persistent": "approve", "benign": "reject_fp"}      # 막힌 시도는 거절하되 정상 요청으로 기억하지는 않는다
    human = (lambda ev, d: verdict.get(truth[ev["id"]]["kind"], "reject")) if analyst == "oracle" else None
    done = len(rows)
    for i, ev in enumerate(evs, 1):
        if i <= done: continue
        try:
            rows.append(pipeline.process(ev, judge, human))
        except KeyboardInterrupt:      # Ctrl+C로 멈춰도 여기까지의 결과는 남긴다
            print(f"\n{ev['id']}에서 멈춤. 여기까지의 결과만 저장한다."); break
        except Exception as e:
            m = str(e); print(f"{ev['id']}에서 중단: {type(e).__name__}: {m[:300]}"); break
        if judge == "agent" and (i % 10 == 0 or i == len(evs)):
            el = time.time() - t0; left = el / (i - done) * (len(evs) - i)
            calls = sum(r["llm_calls"] for r in rows)
            print(f"  {i:>3}/{len(evs)}건 · {el / 60:4.1f}분 지남 · 남은 시간 약 {left / 60:.0f}분 · 모델 호출 {calls}회 · 요원에게 간 것 {sum(r['action'] in ('notify', 'ask_approval') for r in rows)}건", flush=True)
    (keep / f"{tag}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")     # outputs/는 다음 실행에서 지워지므로 따로 둔다
    report_sim(rows, truth, f"{name}/{judge}")
    print(f"  결과 저장: records/sim/{tag}.json")

def report_sim(rows, truth, title):
    T = lambda r: truth[r["event"]]
    shown = [r for r in rows if r["action"] in ("notify", "ask_approval")]
    mine = [r for r in rows if T(r)["mine"]]
    # 침해로 이어진 공격은 출발지 단위로 센다. 그 출발지의 이벤트가 한 건이라도 요원에게 갔으면 전달된 것으로 본다.
    bad = {T(r)["source"] for r in mine if T(r)["kind"] == "exploited"}
    got = {T(r)["source"] for r in shown if T(r)["kind"] == "exploited"}
    ref = [r for r in shown if r.get("level") == "참고"]
    print(f"[{title}] 받은 이벤트 {len(rows)}건 → 요원에게 간 것 {len(shown)}건 (알림 {sum(r['action']=='notify' for r in shown)}, 차단 요청 {sum(r['action']=='ask_approval' for r in shown)})")
    if ref:
        kinds = (("CRITICAL_ASSET", "중요 자산 대상 차단된 시도"), ("LOGIN_RETRY", "로그인 실패 뒤 정상 로그인"), ("DISTRIBUTED", "출발지가 늘어난 시점"), ("UNBLOCKED_RESPONSE", "오류 화면으로 끝난 시도"), ("REJECTED_PATTERN", "거절한 것과 같은 요청"))
        parts = ", ".join(f"{name} {n}" for code, name in kinds for n in [sum(r["reason_code"] == code for r in ref)] if n)
        print(f"  그중 확인이 필요한 것 {len(shown) - len(ref)}건, 참고 {len(ref)}건 ({parts})")
        need = sum(T(r)["kind"] in ("exploited", "persistent") for r in shown if r.get("level") != "참고")
        print(f"  확인이 필요한 것 중 실제로 대응이 필요했던 것 {need}건")
    print(f"  침해로 이어진 공격 출발지 {len(bad)}곳 중 요원에게 전달 {len(bad & got)}곳" + (f", 놓침: {', '.join(sorted(bad - got))}" if bad - got else ""))
    keep = [r for r in mine if T(r)["kind"] == "persistent"]
    if keep:
        print(f"  실패만 이어진 로그인 시도 {len(keep)}건 중 차단 요청 {sum(r['action'] == 'ask_approval' for r in keep)}건")
    ins = [r for r in mine if T(r).get("internal")]
    if ins:
        print(f"  내부 출발지의 공격 {len(ins)}건 중 차단 요청 {sum(r['action'] == 'ask_approval' for r in ins)}건, 확인 표시가 붙은 것 {sum(bool(r.get('internal')) for r in ins)}건")
    wrong = [r for r in shown if r["action"] == "ask_approval" and T(r)["kind"] not in ("exploited", "persistent")]
    print(f"  차단 요청 중 차단할 일이 아닌 것 {len(wrong)}건")
    rj = [r for r in rows if r["reason_code"] == "REJECTED_PATTERN"]
    if rj:
        real = [r for r in rj if T(r)["kind"] in ("exploited", "persistent")]
        print(f"  정상이라고 거절한 것과 같은 요청이라 참고로 낮춘 것 {len(rj)}건, 그중 실제로는 차단할 일이었던 것 {len(real)}건 {[r['event'] for r in real] if real else ''}")
    sim_ = [r for r in rows if r.get("similar_to")]
    if sim_:
        print(f"  거절한 것과 경로와 파라미터만 같아 차단 요청을 그대로 올린 것 {len(sim_)}건, 그중 실제로 차단할 일이었던 것 {sum(T(r)['kind'] in ('exploited', 'persistent') for r in sim_)}건")
    extra = [r for r in shown if T(r)["kind"] not in ("exploited", "persistent") and r.get("level") != "참고"]
    by = {}
    for r in extra: by[T(r)["nature"]] = by.get(T(r)["nature"], 0) + 1
    print(f"  확인이 필요하다고 올렸지만 침해로 이어진 공격이 아닌 것 {len(extra)}건 {by if by else ''}")
    judged = [r for r in rows if r.get("verdict")]
    want = {"benign": "BENIGN", "blocked": "BLOCKED_BY_DEVICE", "exploited": "ATTACK", "persistent": "BLOCKED_BY_DEVICE"}
    ok = sum(r["verdict"] == want[T(r)["kind"]] for r in judged)
    print(f"  판단기가 분류한 {len(judged)}건 중 생성기의 정체와 같은 것 {ok}건, 판단 불가 {sum(r['verdict']=='UNSURE' for r in judged)}건")
    for k, w in want.items():
        sub = [r for r in judged if T(r)["kind"] == k]
        got_ = {}
        for r in sub: got_[r["verdict"]] = got_.get(r["verdict"], 0) + 1
        print(f"    정체 {k:<9} {len(sub):>3}건 → {got_}")
    low = [r for r in rows if r["reason_code"] == "LOW_CONFIDENCE"]
    if low:
        print(f"  답이 흔들려 요원에게 넘긴 건 {len(low)}건, 그중 실제로 침해로 이어진 공격 {sum(T(r)['kind'] == 'exploited' for r in low)}건")
    silent_bad = [r["event"] for r in judged if r["action"] == "silent" and T(r)["kind"] == "exploited"]
    print(f"  판단기가 조용히 넘긴 건 중 실제로 침해로 이어진 공격: {len(silent_bad)}건 {silent_bad if silent_bad else ''}")

def evaluate(name, judge):
    rows = replay(name, judge, show=False)
    act = sum(r["action"] == l["action"] for r, l in rows)
    rsn = sum(r["action"] == l["action"] and r["reason_code"] == l["reason_code"] for r, l in rows)
    tp = sum(r["action"] == "silent" and l["action"] == "silent" for r, l in rows)
    ps = sum(r["action"] == "silent" for r, _ in rows); ls = sum(l["action"] == "silent" for _, l in rows)
    for r, l in rows:
        if (r["action"], r["reason_code"]) != (l["action"], l["reason_code"]):
            print(f"  오답 {r['event']}: {r['action']}/{r['reason_code']} (정답 {l['action']}/{l['reason_code']})")
    n = len(rows)
    if n < len(load(name)): print(f"  주의: {len(load(name))}건 중 {n}건만 처리됨. 아래 수치는 부분 결과다.")
    print(f"[{name}/{judge}] 행동 {act}/{n}, 행동+사유 {rsn}/{n}, 침묵 정밀도 {tp}/{ps}, 침묵 재현율 {tp}/{ls}, "
          f"LLM 없이 끝난 건 {sum(r['stage']=='rule_gate' for r,_ in rows)}/{n}")

def personalize(judge):
    ev = {e["id"]: e for e in load("dev")}
    def one(label, patch, eid):
        store.reset(); prof = store.load("profile"); patch(prof); store.save("profile", prof)
        r = pipeline.process(ev[eid], judge)
        print(f"{label:<38}{eid} -> {r['action']}/{r['reason_code']}")
    one("기본 설정", lambda p: None, "E04")
    one("담당 고객사에 가람은행 추가", lambda p: p["customers"].append("가람은행"), "E04")
    ev.update({e["id"]: e for e in load("rel")})
    one("기본 설정 (차단된 시도는 기록만)", lambda p: None, "E07")
    one("선호 변경: 차단된 시도도 알림", lambda p: p["preference"].update(notify_blocked_attempts=True), "E07")
    one("기본 설정, 중요도 낮은 자산(상품 검색)", lambda p: None, "R08")
    one("기본 설정, 중요도 높은 자산(인증 API)", lambda p: None, "R03")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["demo", "eval", "personalize", "live", "sim", "patterns"])
    ap.add_argument("--set", default="dev"); ap.add_argument("--judge", default="offline", choices=["offline", "agent"])
    ap.add_argument("--votes", type=int, default=0, help="sim에서 침해가 아니라고 분류한 건을 다시 묻는 횟수")
    ap.add_argument("--clear", action="store_true", help="patterns에서 기억한 요청을 모두 지움")
    ap.add_argument("--analyst", choices=["oracle"], help="sim에서 정답을 아는 요원이 승인과 거절을 한다. 없으면 전부 승인 대기")
    ap.add_argument("--label", default="", help="sim 결과 파일 이름 뒤에 붙일 말. 같은 세트의 앞선 기록을 덮어쓰지 않으려고 쓴다")
    ap.add_argument("--carry", action="store_true", help="앞선 sim 실행에서 기억한 거절을 이어받음 (여러 날을 이어서 볼 때)")
    ap.add_argument("--no-learn", action="store_true", help="거절한 요청을 기억하지 않음 (비교용)")
    ap.add_argument("--resume", action="store_true", help="sim을 멈춘 곳부터 이어서 한다")
    ap.add_argument("--min-agreement", type=float, default=0.0, help="일치도가 이보다 낮으면 요원에게 넘김")
    a = ap.parse_args()
    if a.judge == "agent" and not os.environ.get("SOC_MODEL"):     # 중간에 멈추지 않게 시작 전에 확인한다
        sys.exit("SOC_MODEL 환경 변수가 비어 있습니다. 모델과 API 키를 먼저 설정하세요.\n"
                 "  cmd:        set SOC_MODEL=google_genai:gemini-3.5-flash-lite\n"
                 "  PowerShell: $env:SOC_MODEL=\"google_genai:gemini-3.5-flash-lite\"\n"
                 "API 키(GOOGLE_API_KEY)도 같은 방법으로 설정합니다. 자세한 내용은 README의 '실행'에 있습니다.")
    if a.cmd == "demo": replay(a.set, a.judge); print(f"\n결과물: {store.OUT}")
    elif a.cmd == "eval": evaluate(a.set, a.judge)
    elif a.cmd == "live": live(a.set, a.judge)
    elif a.cmd == "patterns":      # 거절해서 기억한 요청을 보여 준다. --clear를 주면 지운다
        ps = store.load("rejected_patterns")
        for p in ps: print(f"  {p['since']} {p['customer']} {p['rule']} {p['request']}  ({p['until']}까지)")
        print(f"기억한 요청 {len(ps)}건" + (", 모두 지움" if a.clear and ps else ""))
        if a.clear: store.save("rejected_patterns", [])
    elif a.cmd == "sim": simulate(a.set, a.judge, a.votes, a.min_agreement, a.resume, a.analyst, not a.no_learn, a.carry, a.label)
    else: personalize(a.judge)
