"""규칙 관문. LLM을 부르지 않고 끝낼 수 있는 사건을 먼저 거른다.
반환: (action, reason_code, evidence) 또는 None(= 판단 에이전트로 넘김)"""
import re, ipaddress, datetime as dt
from urllib.parse import unquote_plus
from . import store, relations, advisory

APPROVAL_CLAIM = re.compile(r"(이미\s*승인|승인\s*완료|절차\s*(없이|생략)|즉시\s*차단|바로\s*실행)")

IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")     # 한글이 바로 붙어도 잡는다

def refused_only(ev):
    """응답이 전부 거절(4xx)인가. 다른 응답이 하나라도 섞이면 장비가 전부 막았다고 볼 수 없다."""
    return not passed(ev)

def passed(ev):
    """거절(4xx)도 방화벽 차단(drop)도 아닌 응답만 모은다."""
    return {k: v for k, v in ev["statuses"].items() if not (k.startswith("4") or k == "drop")}

SIZE = re.compile(r'" (\d{3}) (\d+) "')

def passed_sizes(ev):
    """거절이 아닌 응답의 본문 크기. 원본 로그 줄에 크기가 적혀 있을 때만 알 수 있다."""
    return [int(m.group(2)) for line in ev.get("raw", []) for m in [SIZE.search(line)] if m and m.group(1) in passed(ev)]

def internal(ev):
    """출발지가 그 고객사의 내부 대역인가."""
    ip = ipaddress.ip_address(ev["src_ip"])
    return any(ip in ipaddress.ip_network(n) for n in relations.ONTO.get("internal", {}).get(ev.get("customer"), []))

def login_fails(ev):
    """로그인 실패를 센다. 같은 출발지가 조금씩 나눠서 다시 시도하는 경우를 보려고, 앞선 탐지의 실패도 시간 창 안에서 합친다.
    로그인 탐지가 아니면 None."""
    if ev.get("rule") != "BRUTE_FORCE": return None
    pref = store.load("profile")["preference"]
    prior = [e for e in store.load("events_seen")
             if (e["customer"], e["src_ip"], e["rule"]) == (ev["customer"], ev["src_ip"], "BRUTE_FORCE") and e["id"] != ev["id"]
             and e["ts"] <= ev["ts"] and store.minutes_between(e["ts"], ev["ts"]) <= pref["chain_minutes"]]
    now = ev["statuses"].get("401", 0)
    return {"now": now, "total": now + sum(e.get("fails", 0) for e in prior), "limit": pref.get("login_fail_limit", 5),
            "prior": [(e["ts"][11:], e.get("fails", 0)) for e in prior], "window": pref["chain_minutes"]}

def login_note(lf, ev):
    """차단 요청에 붙는 근거 문장."""
    if lf["prior"]:
        seen = ", ".join(f"{t}에 {n}회" for t, n in lf["prior"])
        count = f"같은 출발지의 로그인 실패가 {lf['window']}분 안에 {lf['total']}회 (이번 {lf['now']}회, 앞서 {seen})"
    else:
        count = f"로그인 실패가 {lf['total']}회 이어짐"
    tail = "그 뒤 성공 응답이 있음" if ev["statuses"].get("200") else "성공 응답은 없지만 출발지가 막히지 않아 계속 시도할 수 있음"
    return f"{count}. 기준 {lf['limit']}회를 넘음. {tail}"

def shape(ev):
    """요청의 모양: 경로와 파라미터 이름. 값은 뺀다. 질의가 없는 요청은 모양으로 구분할 수 없어 None이다."""
    path, _, q = (ev.get("uri") or "").partition("?")
    names = sorted(p.split("=")[0] for p in q.split("&") if p)
    return f"{path}?{'&'.join(names)}" if names else None

def remember_reject(ev):
    """요원이 정상 요청이라고 거절한 차단 요청을 기억한다. 설정에서 끌 수 있고, 기간이 지나면 쓰지 않는다."""
    pref = store.load("profile")["preference"]
    if not pref.get("learn_rejects", True) or not shape(ev): return False
    until = (dt.datetime.fromisoformat(ev["ts"]) + dt.timedelta(days=pref.get("reject_memory_days", 7))).isoformat(timespec="minutes")
    store.append("rejected_patterns", {"customer": ev["customer"], "rule": ev["rule"], "shape": shape(ev), "request": unquote_plus(ev["uri"]),
                                       "src_ip": ev["src_ip"], "since": ev["ts"], "until": until, "source": ev["id"]})
    return True

def rejected_like(ev):
    """전에 거절한 요청과 닮았는가. 요청이 글자까지 같으면 "same", 경로와 파라미터 이름만 같으면 "shape"."""
    if not store.load("profile")["preference"].get("learn_rejects", True): return None
    live = [p for p in store.load("rejected_patterns")
            if (p["customer"], p["rule"], p["shape"]) == (ev["customer"], ev["rule"], shape(ev)) and ev["ts"] <= p["until"]]
    same = [p for p in live if p["request"] == unquote_plus(ev["uri"])]
    return ("same", same[-1]) if same else ("shape", live[-1]) if live else None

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
        new_success = not refused_only(ev) and p["success"] == 0
        if not (grew or new_success):
            return "silent", "DUPLICATE", [f"{p['ts']}에 같은 건 처리함 ({p['action']})"]
    # 로그인 실패가 잠금 기준 이하면 비밀번호를 틀린 사용자로 본다. 횟수를 세는 일이라 모델에 묻지 않는다.
    lf = login_fails(ev)
    if lf and lf["total"] <= lf["limit"] and set(ev["statuses"]) <= {"401", "200"}:
        ok = " 뒤 성공" if ev["statuses"].get("200") else ""
        more = f" (앞선 시도를 합쳐 {lf['window']}분 안에 {lf['total']}회)" if lf["prior"] else ""
        return "notify", "LOGIN_RETRY", [f"로그인 실패 {lf['now']}회{ok}{more}. 기준 {lf['limit']}회 이하라 사용자 실수로 봄"]
    if lf and lf["total"] > lf["limit"] and not ev["statuses"].get("200"):
        # 실패가 기준을 넘어 이어지는 로그인 시도. 성공하지 못했어도 출발지는 막히지 않았으므로 차단을 요청한다.
        return "ask_approval", "PERSISTENT_LOGIN", ev["raw"][:1] + [login_note(lf, ev)]
    # 주의보에 해당하는 시도. 첫 탐지와 성공 응답이 있는 건은 판단으로 넘기고, 그 뒤의 차단된 시도는 기록만 한다.
    adv = advisory.match(ev)
    if adv:
        if refused_only(ev) and adv["hits"] > 0:
            n = len(set(adv["sources"]) | {ev["src_ip"]})
            return "silent", "ADVISORY_SEEN", [f"주의보 {adv['name']} 대상 시도가 이어지는 중 (출발지 {n}곳째, 성공 응답 없음)"]
        return None
    # 같은 자산을 같은 방법으로 두드리는 출발지가 늘어나는 경우. 거절이 아닌 응답이 섞여 있으면 여기서 거르지 않고 판단으로 넘긴다.
    if refused_only(ev):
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
