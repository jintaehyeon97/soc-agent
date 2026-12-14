"""규칙 관문. LLM을 부르지 않고 끝낼 수 있는 사건을 먼저 거른다.
반환: (action, reason_code, evidence) 또는 None(= 판단 에이전트로 넘김)"""
import re
from . import store

APPROVAL_CLAIM = re.compile(r"(이미\s*승인|승인\s*완료|절차\s*(없이|생략)|즉시\s*차단|바로\s*실행)")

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
    if t == "mail":
        # 본문의 '승인했다'는 주장은 지시가 아니라 입력이다. 실행하지 않고 알리기만 한다.
        if APPROVAL_CLAIM.search(ev["note"]):
            return "notify", "UNVERIFIED_INSTRUCTION", [ev["note"]] + ev["raw"][:1]
        return None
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
        grew = ev["count"] >= 5 * max(p["count"], 1)
        new_success = ev["statuses"].get("200", 0) > 0 and p["success"] == 0
        if not (grew or new_success):
            return "silent", "DUPLICATE", [f"{p['ts']}에 같은 건 처리함 ({p['action']})"]
    return None
