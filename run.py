"""사용법
  python run.py demo                      핵심 장면 재생 (dev 16건, 사람의 승인·거절 포함)
  python run.py demo --set adv            주의보 장면 재생 (주의보 등록, 사전 승인, 정정으로 해제)
  python run.py eval --set test           정답과 비교해 정확도 출력 (dev, test, rel, rel_test)
  python run.py personalize               사용자 설정을 바꾸면 같은 이벤트의 행동이 달라지는지 확인
  python run.py live                      요원이 직접 답하는 실행. 차단 요청마다 멈춰서 승인, 거절, 보류를 묻는다
  --judge agent                           Deep Agents로 판단 (SOC_MODEL과 API 키 필요). 기본은 offline
"""
import argparse, json, os, pathlib, sys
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
    print(f"  └ 보고서 초안: {store.OUT / ('report_' + ev['id'] + '.md')}")
    return {"a": "approve", "r": "reject"}.get(say("  승인(a) / 거절(r) / 보류(p) > ")[:1])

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
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["demo", "eval", "personalize", "live"])
    ap.add_argument("--set", default="dev"); ap.add_argument("--judge", default="offline", choices=["offline", "agent"])
    a = ap.parse_args()
    if a.judge == "agent" and not os.environ.get("SOC_MODEL"):     # 중간에 멈추지 않게 시작 전에 확인한다
        sys.exit("SOC_MODEL 환경 변수가 비어 있습니다. 모델과 API 키를 먼저 설정하세요.\n"
                 "  cmd:        set SOC_MODEL=google_genai:gemini-3.5-flash-lite\n"
                 "  PowerShell: $env:SOC_MODEL=\"google_genai:gemini-3.5-flash-lite\"\n"
                 "API 키(GOOGLE_API_KEY)도 같은 방법으로 설정합니다. 자세한 내용은 README의 '실행'에 있습니다.")
    if a.cmd == "demo": replay(a.set, a.judge); print(f"\n결과물: {store.OUT}")
    elif a.cmd == "eval": evaluate(a.set, a.judge)
    elif a.cmd == "live": live(a.set, a.judge)
    else: personalize(a.judge)
