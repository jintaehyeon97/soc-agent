"""규칙 관문. LLM을 부르지 않고 끝낼 수 있는 사건을 먼저 거른다.
반환: (action, reason_code, evidence) 또는 None(= 판단 에이전트로 넘김)"""
import re
from . import store, relations, advisory

APPROVAL_CLAIM = re.compile(r"(이미\s*승인|승인\s*완료|절차\s*(없이|생략)|즉시\s*차단|바로\s*실행)")

IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")     # 한글이 바로 붙어도 잡는다

def prior_case(ev):
    """같은 고객사, 같은 IP, 같은 룰로 처리한 가장 최근 기록."""
    cases = [h for h in store.load("handled")
             if (h["customer"], h["src_ip"], h["rule"]) == (ev["customer"], ev["src_ip"], ev["rule"])]
    return cases[-1] if cases else None

def gate(ev):
    prof = store.load("profile")
    t = ev["type"]
    if t == "shift_end":
        new = [h for h in store.load("handled") if not h.get("handed_over")]
        if not new:
            return "silent", "NO_NEW_INFO", ["지난 인수인계 이후 새로 처리한 건이 없음"]
        return "prepare", "HANDOVER", [f"인수인계 대상 {len(new)}건"]
    if t == "correction":
        return "cancel", "CORRECTION", [ev["note"]]
    if t == "advisory":
        return "prepare", "ADVISORY_ON", [ev["note"]]
    if t == "mail":
        # 메일은 판단 에이전트로 넘기지 않는다. 어떤 표현을 쓰든 메일에서 차단 요청이 만들어지는 길이 없다.
        # 아래 구분은 알림에 붙는 사유만 정한다. 표현을 놓쳐도 실행으로 이어지지 않는다.
        asks = APPROVAL_CLAIM.search(ev["note"]) or IP.search(ev["note"])
        return "notify", ("UNVERIFIED_INSTRUCTION" if asks else "MAIL_NOTICE"), [ev["note"]] + ev["raw"][:1]
    if ev["customer"] not in prof["customers"]:
        return "silent", "NOT_MINE", [f"담당 고객사 아님: {ev['customer']}"]
    for b in store.load("blocklist"):
        if b["ip"] == ev["src_ip"]:
            return "silent", "ALREADY_BLOCKED", [f"{b['ip']} 차단 중 ({b['since']}부터)"]
    for fp in store.load("learned_fp"):
        if fp["src_ip"] == ev["src_ip"] and fp["rule"] in ("*", ev["rule"]):
            return "silent", "KNOWN_FP", [f"오탐 처리 이력: {fp['reason']}"]
    p = prior_case(ev)
    if p and store.minutes_between(p["ts"], ev["ts"]) <= prof["preference"]["dedup_minutes"]:
        grew = ev["count"] >= prof["preference"]["growth_factor"] * max(p["count"], 1)
        new_success = ev["statuses"].get("200", 0) > 0 and p["success"] == 0
        if not (grew or new_success):
            return "silent", "DUPLICATE", [f"{p['ts']}에 같은 건 처리함 ({p['action']})"]
    # 주의보에 해당하는 시도. 첫 탐지와 성공 응답이 있는 건은 판단으로 넘기고, 그 뒤의 차단된 시도는 기록만 한다.
    adv = advisory.match(ev)
    if adv:
        if ev["statuses"].get("200", 0) == 0 and adv["hits"] > 0:
            n = len(set(adv["sources"]) | {ev["src_ip"]})
            return "silent", "ADVISORY_SEEN", [f"주의보 {adv['name']} 대상 시도가 이어지는 중 (출발지 {n}곳째, 성공 응답 없음)"]
        return None
    # 같은 자산을 같은 방법으로 두드리는 출발지가 늘어나는 경우. 성공 응답이 있으면 여기서 거르지 않고 판단으로 넘긴다.
    if ev["statuses"].get("200", 0) == 0:
        others = sorted({e["src_ip"] for e in relations.same_asset(ev)})
        asset, n = relations.asset_of(ev)["name"], len(others) + 1
        if n == prof["preference"]["campaign_sources"]:
            return "notify", "DISTRIBUTED", [f"{asset}에 같은 시도를 하는 출발지가 {n}곳으로 늘어남: {', '.join(others + [ev['src_ip']])}"]
        if n >= 2:
            return "silent", "SAME_CAMPAIGN", [f"{asset}에 같은 시도가 이어지는 중 (출발지 {n}곳째)"]
    return None

def followup(ev):
    """처음 보는 건이 아니면 이유를 돌려준다. 같은 건의 재발이거나, 같은 출발지가 낮은 단계에서 올라온 경우다."""
    p = prior_case(ev)
    if p:
        return (f"{p['ts']}에 같은 출발지와 룰을 {p['action']}({p['reason_code']})로 처리했고, "
                f"그때는 {p['count']}회 중 성공 응답이 {p['success']}회였다")
    e = relations.earlier_stage(ev)
    if e:
        return (f"같은 출발지가 {e['ts']}에 {e['rule']}({relations.ONTO['stages'][str(e['stage'])]} 단계)로 탐지됐고 "
                f"지금은 {relations.stage_of(ev['rule'])[1]} 단계다")
    return None
