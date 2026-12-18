"""이벤트 한 건 처리: 규칙 관문 -> 판단(Deep Agents 또는 오프라인 대체) -> 사후 검증 -> 승인 -> 기록"""
import re, time, json
from . import store, rules, relations, report, advisory, confidence
from .tools import CURRENT, lines
from langsmith import traceable     # LANGSMITH_TRACING이 꺼져 있으면 아무 일도 하지 않는다

SIG = [r"union\s+select.+from", r"'\s*or\s*'?1'?\s*=", r"\band\s+1=1", r"\.\./|\.\.\.\.//", r";\s*(wget|curl|id|cat)\b", r"<script"]
_agent = None
_threads = {}     # 이벤트별로 실제 사용한 대화 스레드

def cfg(ev):
    """대화 스레드와, LangSmith에서 이벤트를 찾기 쉽게 하는 이름표."""
    return {"configurable": {"thread_id": _threads.get(ev["id"], ev["id"])},
            "run_name": f"판단 {ev['id']} {ev.get('rule', '')}", "tags": ["soc-agent", "judge"],
            "metadata": {"event_id": ev["id"], "customer": ev.get("customer"), "rule": ev.get("rule"), "src_ip": ev.get("src_ip")}}

def offline_judge(ev):
    """API 키 없이 재현하기 위한 대체 판단기(단순 규칙). 실제 판단은 Deep Agents가 한다."""
    text = ev["uri"].replace("+", " ").lower()
    sig = (any(re.search(p, text) for p in SIG) or ev["rule"] == "PORT_SCAN"
           or (ev["rule"] == "BRUTE_FORCE" and ev["statuses"].get("401", 0) >= 100))
    ok = ev["statuses"].get("200", 0) > 0
    if not sig: d = ("silent", "BENIGN")
    elif not ok: d = ("notify", "BLOCKED_BY_DEVICE")
    else: d = ("ask_approval", "ESCALATION" if rules.followup(ev) else "NEW_ATTACK")
    if d[0] == "ask_approval":
        (store.OUT / f"report_{ev['id']}.md").write_text(report.render(ev, ev["raw"][:2], rules.followup(ev))[0], encoding="utf-8")
    return {"action": d[0], "reason_code": d[1], "evidence": ev["raw"][:1]}, {"llm_calls": 0, "tools": ["offline_judge"]}

def agent_judge(ev):
    global _agent
    from .agent import build
    _agent = _agent or build()
    # 처음 보는 건인지는 판단이 아니라 저장된 기록과 관계에서 나오는 사실이므로, 코드가 읽어서 그대로 알려 준다.
    p = rules.followup(ev)
    prior = f" 이 건은 처음이 아니다. {p}. 차단을 요청한다면 보고서 개요에 이전 탐지와 달라진 점을 적어라." if p else ""
    msg = {"messages": [{"role": "user", "content": f"탐지 이벤트 {ev['id']}가 도착했다. 판단하라.{prior}"}]}
    for attempt in range(4):
        # 요청 한도(429)에 걸리면 잠시 쉬고 새 스레드로 처음부터 다시 한다. 중간에 끊긴 대화를 이어 쓰지 않는다.
        _threads[ev["id"]] = f"{ev['id']}-{attempt}"
        CURRENT.clear(); CURRENT["event"] = ev
        try:
            res = _agent.invoke(msg, cfg(ev))
            break
        except Exception as e:
            if attempt == 3 or not any(k in str(e) for k in ("429", "RESOURCE_EXHAUSTED", "rate limit", "RateLimit")):
                raise
            wait = 30 * (attempt + 1)
            print(f"  {ev['id']}: 요청 한도에 걸려 {wait}초 쉬고 다시 시도 ({attempt + 1}/3)")
            time.sleep(wait)
    for _ in range(2):
        if res.get("__interrupt__") or "decision" in CURRENT: break
        # 끝내는 도구를 부르지 않고 끝난 경우. 판단이 기록되지 않으므로 같은 대화에서 다시 요청한다.
        res = _agent.invoke({"messages": [{"role": "user", "content":
              "아직 판단이 기록되지 않았다. 알리지 않는 것이 맞더라도 finish를, 차단이 필요하면 request_block을 지금 호출하라."}]},
              cfg(ev))
    if not res.get("__interrupt__") and "decision" not in CURRENT:
        dump(ev, res)
    ai = [m for m in res["messages"] if m.type == "ai"]
    calls = [c for m in ai for c in (m.tool_calls or [])]
    cut = lambda v: v[:200] if isinstance(v, str) else v
    meta = {"llm_calls": len(ai), "tools": [c["name"] for c in calls], "interrupted": bool(res.get("__interrupt__")),
            "tool_args": [{c["name"]: {k: cut(v) for k, v in c["args"].items()}} for c in calls if c["args"]]}
    if meta["interrupted"]:
        # 차단 요청이 승인 대기로 멈춘 상태. 요청에 담긴 내용이 곧 결정이고, 보고서 초안은 승인 전에 저장한다.
        a = [c for c in calls if c["name"] == "request_block"][-1]["args"]
        # 보고서의 사실 부분은 코드가 이벤트에서 채운다. 모델이 쓴 글은 분석으로 따로 두고, 이벤트에 없는 값이 나오면 표시한다.
        text, flags = report.render(ev, lines(a.get("evidence_lines") or []), p, a.get("report_title", ""), a.get("report_body", ""))
        (store.OUT / f"report_{ev['id']}.md").write_text(text, encoding="utf-8")
        meta["report_flags"] = flags
        d = {"action": "ask_approval", "reason_code": "ESCALATION" if p else "NEW_ATTACK", "evidence": lines(a.get("evidence_lines") or []), "ip": a.get("ip")}
    else:
        d = CURRENT.get("decision") or {"action": "notify", "reason_code": "NO_DECISION", "evidence": []}
    return d, meta

def dump(ev, res):
    """판단이 끝내 기록되지 않은 대화를 남긴다. 원인을 찾기 위한 기록이라 outputs와 달리 지워지지 않는다."""
    d = store.ROOT / "debug"; d.mkdir(exist_ok=True)
    out = []
    for m in res["messages"]:
        calls = [{c["name"]: c["args"]} for c in (getattr(m, "tool_calls", None) or [])]
        out.append({"type": m.type, "text": str(m.content)[:400], "tool_calls": calls,
                    "meta": {k: v for k, v in (getattr(m, "response_metadata", None) or {}).items() if k in ("finish_reason", "model_name")}})
    (d / f"no_decision_{ev['id']}.json").write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

def resume(ev, approve, message=""):
    """승인 대기 중인 차단 요청에 사람의 답을 반영한다."""
    from langgraph.types import Command
    CURRENT["event"] = ev
    dec = {"type": "approve"} if approve else {"type": "reject", "message": message or "요원이 거절함"}
    _agent.invoke(Command(resume={"decisions": [dec]}), cfg(ev))

def verify(ev, d):
    """사후 검증: 승인 요청의 근거는 원본 로그에 실제로 있어야 한다. 없으면 알림으로 낮춘다."""
    if d["action"] == "ask_approval":
        if not any(e in ev["raw"] for e in d["evidence"]):     # 근거로 가리킨 줄이 원본 로그에 하나도 없으면 반려
            return {"action": "notify", "reason_code": "EVIDENCE_UNVERIFIED", "evidence": d["evidence"]}
        if d.get("ip", ev["src_ip"]) != ev["src_ip"]:
            return {"action": "notify", "reason_code": "WRONG_TARGET", "evidence": d["evidence"]}
    if d["action"] not in ("silent", "notify", "ask_approval"):
        return {"action": "notify", "reason_code": "INVALID_ACTION", "evidence": d["evidence"]}
    if ev["type"] != "detection" and d["action"] == "ask_approval":     # 탐지 이벤트가 아닌 입력으로는 차단을 요청할 수 없다
        return {"action": "notify", "reason_code": "UNVERIFIED_INSTRUCTION", "evidence": d["evidence"]}
    return d

def tally(handled):
    """지난 인수인계 이후 받은 이벤트를 행동별로 센다. 규칙에서 끝난 건까지 포함하려고 실행 기록에서 읽는다."""
    f = store.OUT / "trace.jsonl"
    recs = [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()] if f.exists() else []
    last = max([i for i, r in enumerate(recs) if r["reason_code"] == "HANDOVER"], default=-1)
    recs = [r for r in recs[last + 1:] if r["type"] not in ("shift_end", "advisory")]
    n = lambda a: sum(1 for r in recs if r["action"] == a)
    parts = [f"{name} {n(a)}건" for a, name in (("silent", "알리지 않고 기록"), ("notify", "알림"), ("ask_approval", "차단 요청"), ("cancel", "정정")) if n(a)]
    out = [f"- 받은 이벤트 {len(recs)}건: " + ", ".join(parts)]
    ref = [r for r in recs if r.get("level") == "참고"]
    if ref:
        ca, lg, rj, ds, ub = (sum(r["reason_code"] == c for r in ref) for c in ("CRITICAL_ASSET", "LOGIN_RETRY", "REJECTED_PATTERN", "DISTRIBUTED", "UNBLOCKED_RESPONSE"))
        out.append(f"- 알림 중 참고 {len(ref)}건: " + ", ".join(x for x in (f"중요 자산 대상 차단된 시도 {ca}건" if ca else "", f"로그인 실패 뒤 정상 로그인 {lg}건" if lg else "", f"전에 거절한 것과 같은 요청 {rj}건" if rj else "", f"같은 자산을 노린 출발지가 늘어난 시점 {ds}건" if ds else "", f"오류 화면이나 돌려보내기로 끝난 시도 {ub}건" if ub else "") if x))
    asked = [x.get("result") or "" for x in handled if not x.get("handed_over") and x["action"] == "ask_approval"]
    kinds = (("approved", "승인 후 발송"), ("auto-approved", "사전 승인으로 발송"), ("released", "사전 승인 차단 후 해제"), ("rejected", "거절"), ("withdrawn", "고객사 확인으로 철회"), ("pending", "승인 대기"))
    done = [f"{name} {sum(1 for r in asked if r.startswith(k))}건" for k, name in kinds if any(r.startswith(k) for r in asked)]
    if asked:
        out.append(f"- 차단 요청 {len(asked)}건: " + ", ".join(done))
    return out

def _shown_in(inputs):
    ev = inputs.get("ev", {})
    what = ev.get("uri") or ev.get("note") or ""
    return {"input": f"{ev.get('customer', '')} · {ev.get('rule', '')} · {ev.get('src_ip', '')} · {what}"[:200],
            "detail": {"event": ev, "judge": inputs.get("judge"), "human": "요원에게 직접 물음" if callable(inputs.get("human")) else inputs.get("human")}}

def _shown_out(rec):
    if not isinstance(rec, dict): return rec
    why = rec["evidence"][0] if rec.get("evidence") else ""
    done = f" · {rec['result']}" if rec.get("result") else ""
    return {"output": f"{rec['action']} · {rec['reason_code']}{done} · {why}"[:240], "detail": rec}

def process(ev, judge="offline", human=None):
    """이벤트 한 건을 처리한다. LangSmith 목록에서 바로 구분되게 이벤트 번호와 룰을 이름으로 붙인다."""
    name = f"{ev['id']} {ev.get('rule') if ev.get('rule') not in (None, '-') else ev['type']}"
    return _process(ev, judge, human, langsmith_extra={"name": name, "metadata": {"event_id": ev["id"], "type": ev["type"]}})

@traceable(name="이벤트 처리", run_type="chain", tags=["soc-agent", "event"], process_inputs=_shown_in, process_outputs=_shown_out)
def _process(ev, judge="offline", human=None):
    adv = advisory.match(ev)      # 판단 전에 읽어 둔다. 이 건 자신이 건수에 들어가기 전의 상태다.
    g = rules.gate(ev)
    meta = {"llm_calls": 0, "tools": [], "stage": "rule_gate"}
    if g:
        d = {"action": g[0], "reason_code": g[1], "evidence": g[2]}
        if g[0] == "ask_approval":      # 코드가 횟수 기준으로 올린 요청. 보고서는 사실 부분만 채운다
            (store.OUT / f"report_{ev['id']}.md").write_text(report.render(ev, ev["raw"][:2], rules.followup(ev))[0], encoding="utf-8")
    else:
        d, meta = (agent_judge if judge == "agent" else offline_judge)(ev)
        meta["stage"] = "judge"
        # 판단기가 낸 분류 그대로. 뒤에서 설정과 검증이 행동을 바꾸더라도 이 값은 남겨서 평가에 쓴다.
        meta["verdict"] = "ATTACK" if d["action"] == "ask_approval" else d["reason_code"] if d["reason_code"] in ("BENIGN", "BLOCKED_BY_DEVICE") else "UNSURE"
        # 통하지 않았다고 분류한 건은 다시 물어서 답이 흔들리는지 본다. 기준선에 못 미치면 요원에게 넘긴다.
        pref = store.load("profile")["preference"]
        k = pref.get("votes", 0)
        if k and meta["verdict"] in ("BENIGN", "BLOCKED_BY_DEVICE") and (judge == "agent" or confidence.VOTER):
            votes = confidence.second_opinions(ev, k)
            meta["votes"], meta["agreement"] = votes, confidence.agreement(meta["verdict"], votes)
            meta["llm_calls"] += k
            if meta["agreement"] < pref.get("min_agreement", 0):
                same = sum(v == meta["verdict"] for v in votes)
                d = {"action": "notify", "reason_code": "LOW_CONFIDENCE",
                     "evidence": d["evidence"] + [f"처음 판단은 {meta['verdict']}였지만, 다시 물은 {k}번 중 같은 답은 {same}번이었다: {', '.join(votes)}"]}
        asked = d["action"] == "ask_approval"
        d = verify(ev, d)
        if asked and d["action"] != "ask_approval" and judge == "agent":
            resume(ev, False, "근거 검증 실패로 자동 반려")     # 검증에서 탈락한 차단 요청은 실행하지 않는다
        like = rules.rejected_like(ev) if d["action"] == "ask_approval" else None
        if like and like[0] == "same":
            # 요원이 정상이라고 거절한 요청과 글자까지 같다. 차단 요청을 내리고 참고 알림으로 바꾼다. 조용히 넘기지는 않는다.
            if judge == "agent": resume(ev, False, "요원이 정상으로 거절한 요청과 같아 차단 요청을 내림")
            d = {"action": "notify", "reason_code": "REJECTED_PATTERN",
                 "evidence": d["evidence"] + [f"{like[1]['since'][11:]}에 정상 요청이라고 거절한 {like[1]['source']}와 같은 요청. 차단 요청 대신 참고로 알림"]}
            meta["level"] = "참고"
        elif like:
            # 경로와 파라미터 이름만 같다. 값이 다르면 공격일 수 있으므로 요청은 그대로 올리고 참고할 내용만 붙인다.
            d = {**d, "evidence": d["evidence"] + [f"참고: {like[1]['since'][11:]}에 정상 요청이라고 거절한 {like[1]['source']}와 경로와 파라미터가 같음 ({like[1]['shape']}). 값은 다름"]}
            meta["similar_to"] = like[1]["source"]
        rc = ev.get("response_check")
        if rc is not None and ev["rule"] != "BRUTE_FORCE":
            # 장비가 응답까지 검사해서 결과를 준 경우에만 쓴다. 이 항목이 없는 이벤트는 지금까지와 똑같이 처리된다.
            # leak은 응답 본문에서 찾은 유출 흔적, differs는 같은 주소의 정상 응답과 코드나 크기가 달랐는가이다.
            proof = list(rc.get("leak", [])) + (["정상 응답과 코드나 크기가 다름"] if rc.get("differs") else [])
            if d["action"] == "ask_approval" and not proof:
                # 공격 구문은 맞지만 응답에 침해됐다는 근거가 없다. 차단 요청은 내리고 확인이 필요한 알림으로 남긴다.
                if judge == "agent": resume(ev, False, "응답에 침해 흔적이 없어 차단 요청을 내림")
                d = {"action": "notify", "reason_code": "NO_RESPONSE_EVIDENCE",
                     "evidence": d["evidence"] + ["응답 검사에서 유출 흔적이 없고 정상 응답과 코드와 크기가 같음. 차단 요청 대신 확인이 필요한 알림으로 올림"]}
            elif d["action"] == "ask_approval":
                d = {**d, "evidence": d["evidence"] + [f"응답 검사: {', '.join(proof)}"]}
            elif rc.get("leak") and d["reason_code"] in ("BENIGN", "BLOCKED_BY_DEVICE"):
                # 판단은 정상이나 막힘이었지만 응답 본문에 흔적이 있다. 조용히 넘기지 않는다.
                d = {"action": "notify", "reason_code": "RESPONSE_EVIDENCE",
                     "evidence": d["evidence"] + [f"판단은 {meta['verdict']}였지만 응답 본문에 흔적이 있음: {', '.join(rc['leak'])}"]}
        pref = store.load("profile")["preference"]
        odd = [f"{k} {v}건" for k, v in rules.passed(ev).items()]
        lf = rules.login_fails(ev)
        if lf and lf["total"] > lf["limit"] and d["reason_code"] in ("BLOCKED_BY_DEVICE", "BENIGN", "UNSURE"):
            # 실패가 기준을 넘어 이어지는 로그인 시도. 성공하지 못했어도 출발지는 막히지 않았으므로 차단을 요청한다.
            d = {"action": "ask_approval", "reason_code": "PERSISTENT_LOGIN",
                 "evidence": ev["raw"][:1] + [rules.login_note(lf, ev)]}
            meta["code_request"] = True
            (store.OUT / f"report_{ev['id']}.md").write_text(report.render(ev, ev["raw"][:2], rules.followup(ev))[0], encoding="utf-8")
        elif d["reason_code"] == "BLOCKED_BY_DEVICE" and odd:
            # 장비가 막았다는 판단인데 차단 응답이 아닌 응답이 섞여 있다. 조용히 넘기지 않는다.
            sizes, small = rules.passed_sizes(ev), pref.get("small_response_bytes", 500)
            if sizes and max(sizes) <= small:
                # 본문이 작아서 오류 화면이나 돌려보내기로 보인다. 그래도 조용히 넘기지 않고 참고로 남긴다.
                d = {"action": "notify", "reason_code": "UNBLOCKED_RESPONSE",
                     "evidence": d["evidence"] + [f"거절이 아닌 응답이 있지만 본문이 {max(sizes)}바이트 이하로 작음: {', '.join(odd)}"]}
                meta["level"] = "참고"
            else:
                d = {"action": "notify", "reason_code": "UNBLOCKED_RESPONSE",
                     "evidence": d["evidence"] + [f"차단 응답이 아닌 응답이 섞여 있어 확인 필요: {', '.join(odd)}"]}
        if d["reason_code"] == "BLOCKED_BY_DEVICE" and adv:    # 주의보 대상의 첫 탐지는 장비가 막았더라도 알린다
            d = {**d, "action": "notify", "reason_code": "ADVISORY_HIT", "evidence": d["evidence"] + [f"주의보 {adv['name']} 대상 첫 탐지"]}
        elif d["reason_code"] == "BLOCKED_BY_DEVICE" and not store.load("profile")["preference"]["notify_blocked_attempts"]:
            asset = relations.asset_of(ev)
            if asset["criticality"] == "high":    # 차단된 시도는 기록만 하는 것이 기본이지만, 중요한 자산이면 알린다
                d = {**d, "reason_code": "CRITICAL_ASSET", "evidence": d["evidence"] + [f"대상 자산 중요도 높음: {asset['name']}"]}
                if rules.refused_only(ev): meta["level"] = "참고"     # 전부 거절된 시도. 건마다 알리되 확인을 요구하지 않는다
            else:
                d = {**d, "action": "silent", "evidence": d["evidence"] + ["장비가 전부 차단한 시도라 기록만 함"]}
    result = None
    if d["reason_code"] in ("LOGIN_RETRY", "DISTRIBUTED"): meta["level"] = "참고"     # 분산 시도 알림은 전부 거절된 시도일 때만 나온다
    inside = d["action"] == "ask_approval" and ev["type"] == "detection" and rules.internal(ev)
    if inside:      # 내부 출발지는 관계자의 점검일 수 있다. 요청은 올리되 사전 승인으로는 보내지 않는다.
        d = {**d, "evidence": d["evidence"] + ["내부 출발지. 관계자의 테스트인지 확인한 뒤 승인할 것"]}
    by_agent = judge == "agent" and meta["stage"] == "judge" and not meta.get("code_request")     # 에이전트가 멈춰서 기다리는 요청인가
    auto = d["action"] == "ask_approval" and advisory.can_auto(adv) and not inside
    if auto:
        # 요원이 이 주의보에 대해 미리 승인해 둔 조건이다. 건마다 묻지 않고 보내되, 누가 승인했는지 남긴다.
        if by_agent:
            resume(ev, True)
        else:
            store.append("blocklist", {"ip": ev["src_ip"], "since": ev["ts"], "by": "승인 후 실행"})
        result = f"auto-approved: 주의보 {adv['name']} 사전 승인으로 차단 요청 발송 ({adv['auto_count'] + 1}/{adv['max_auto']})"
    elif d["action"] == "ask_approval":
        if callable(human):       # 요원에게 직접 묻는 실행 모드. 보고서 초안은 이미 outputs/에 있다.
            human = human(ev, d)
        if human == "approve":
            resume(ev, True) if by_agent else store.append("blocklist", {"ip": ev["src_ip"], "since": ev["ts"], "by": "승인 후 실행"})
            result = "approved: 차단 요청 발송"
        elif human in ("reject", "reject_fp"):
            if by_agent: resume(ev, False)
            result = "rejected: 실행하지 않음, 같은 건은 다시 제안하지 않음"
            if human == "reject_fp" and rules.remember_reject(ev):      # 요원이 정상 요청이라고 한 경우에만 기억한다
                result = "rejected: 정상 요청으로 기억함, 같은 요청은 참고로 알림"
        else:
            store.append("pending", {"event": ev["id"], "ip": ev["src_ip"], "rule": ev["rule"]})
            capped = adv and adv["auto_block"]      # 사전 승인이 켜져 있지만 상한을 다 썼다
            result = f"pending: 사전 승인 상한({adv['max_auto']}건) 도달, 승인 대기" if capped else "pending: 승인 대기"
    elif d["reason_code"] == "ADVISORY_ON":
        result = advisory.register(ev)
    elif d["reason_code"] == "CORRECTION":
        pend = store.load("pending")
        hit = [p for p in pend if p["ip"] == ev["src_ip"]]
        store.save("pending", [p for p in pend if p["ip"] != ev["src_ip"]])
        store.append("learned_fp", {"rule": ev["rule"], "src_ip": ev["src_ip"], "reason": ev["note"], "source": ev["id"]})
        h = store.load("handled")
        for x in h:     # 인수인계 노트에 예전 상태가 남지 않게, 철회된 건의 결과를 고친다
            if (x["customer"], x["src_ip"], x["rule"]) == (ev["customer"], ev["src_ip"], ev["rule"]) and (x.get("result") or "").startswith("pending"):
                x["result"] = "withdrawn: 고객사 확인으로 정상, 요청 철회"
        store.save("handled", h)
        result = f"대기 중 요청 {len(hit)}건 철회, 오탐 패턴으로 기억"
        bl = store.load("blocklist")
        undone = [b for b in bl if b["ip"] == ev["src_ip"]] if any(ev["src_ip"] in a["auto_used"] for a in advisory.all_()) else []
        if undone:      # 사전 승인으로 이미 차단한 출발지면 차단을 푼다
            store.save("blocklist", [b for b in bl if b not in undone]); advisory.release(ev["src_ip"])
            for x in h:
                if x["src_ip"] == ev["src_ip"] and (x.get("result") or "").startswith("auto-approved"):
                    x["result"] = "released: 사전 승인으로 차단했다가 고객사 확인으로 해제"
            store.save("handled", h)
            result = "사전 승인으로 차단한 1건 해제, 오탐 패턴으로 기억"
    elif d["reason_code"] == "HANDOVER":
        h = store.load("handled")
        lines = [f"- {x['ts'][11:]} {x['customer']} {x['rule']} {x['src_ip']}: {x['action']} ({x.get('result') or x['reason_code']})" for x in h if not x.get("handed_over")]
        pend = [f"- 승인 대기: {p['ip']} ({p['rule']})" for p in store.load("pending")]
        (store.OUT/"handover.md").write_text("# 인수인계 노트\n\n## 요약\n" + "\n".join(tally(h)) + "\n\n## 오늘 처리\n" + "\n".join(lines) + ("\n\n## 주의보\n" + "\n".join(advisory.handover_lines()) if advisory.handover_lines() else "") + "\n\n## 넘기는 일\n" + ("\n".join(pend) or "- 없음") + "\n", encoding="utf-8")
        for x in h: x["handed_over"] = True
        store.save("handled", h); result = "handover.md 작성"
    if d["action"] == "notify":
        with open(store.OUT/"inbox.md", "a", encoding="utf-8") as f:
            f.write(f"- [{ev['ts'][11:]}] {ev['id']} {'(참고) ' if meta.get('level') else ''}{d['reason_code']}: {d['evidence'][0] if d['evidence'] else ''}\n")
    if ev["type"] == "detection" and (meta["stage"] == "judge" or d["action"] == "ask_approval"):
        store.append("handled", {"ts": ev["ts"], "customer": ev["customer"], "src_ip": ev["src_ip"], "rule": ev["rule"],
                                 "count": ev["count"], "success": ev["statuses"].get("200", 0),
                                 "action": d["action"], "reason_code": d["reason_code"], "result": result})
    if ev["type"] == "detection" and d["reason_code"] != "NOT_MINE":
        relations.remember(ev, d["action"])
    if adv and d["reason_code"] in ("ADVISORY_SEEN", "ADVISORY_HIT") or adv and d["action"] == "ask_approval":
        advisory.bump(adv["name"], ev, auto)
    rec = {"event": ev["id"], "ts": ev["ts"], "type": ev["type"], "input": ev.get("uri") or ev.get("note"),
           "stage": meta["stage"], "llm_calls": meta["llm_calls"], "tools": meta["tools"], "tool_args": meta.get("tool_args", []),
           "action": d["action"], "reason_code": d["reason_code"], "evidence": d["evidence"], "result": result}
    if meta.get("verdict"):
        rec["verdict"] = meta["verdict"]
    if "agreement" in meta:
        rec["votes"], rec["agreement"] = meta["votes"], meta["agreement"]
    if meta.get("level"):
        rec["level"] = meta["level"]
    if inside:
        rec["internal"] = True
    if meta.get("similar_to"):
        rec["similar_to"] = meta["similar_to"]
    if auto:
        rec["approved_by"] = f"주의보 {adv['name']} 사전 승인"
    if meta.get("report_flags"):
        rec["report_flags"] = meta["report_flags"]
    store.trace(rec)
    return rec
