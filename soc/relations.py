"""이벤트 사이의 관계. data/ontology.json에 적힌 개념(출발지, 대상 자산, 공격 단계)으로 이벤트를 잇는다."""
import json, os
from . import store

OFF = os.environ.get("SOC_NO_RELATIONS") == "1"    # 관계를 쓰지 않았을 때와 비교하기 위한 스위치

ONTO = json.loads((store.ROOT / "data/ontology.json").read_text(encoding="utf-8"))

def asset_of(ev):
    """요청 주소로 대상 자산을 찾는다. 가장 길게 맞는 주소를 쓴다."""
    uri = "" if OFF else (ev.get("uri") or "")
    hits = [a for a in ONTO["assets"].get(ev.get("customer"), []) if uri.startswith(a["prefix"])]
    return max(hits, key=lambda a: len(a["prefix"])) if hits else {"prefix": None, "name": "분류되지 않은 자산", "criticality": "normal"}

def stage_of(rule):
    n = ONTO["rule_stage"].get(rule, 2)
    return n, ONTO["stages"][str(n)]

def remember(ev, action):
    """관계를 따라갈 수 있게, 담당 고객사의 탐지 이벤트를 남긴다."""
    a = asset_of(ev)
    store.append("events_seen", {"id": ev["id"], "ts": ev["ts"], "customer": ev["customer"], "src_ip": ev["src_ip"],
                                 "rule": ev["rule"], "stage": stage_of(ev["rule"])[0], "asset": a["prefix"],
                                 "success": ev["statuses"].get("200", 0), "fails": ev["statuses"].get("401", 0), "action": action})

def pref(key):
    return store.load("profile")["preference"][key]

def same_source(ev):
    """같은 출발지가 다른 룰로 탐지된 최근 이벤트."""
    if OFF: return []
    return [e for e in store.load("events_seen")
            if e["customer"] == ev["customer"] and e["src_ip"] == ev["src_ip"] and e["rule"] != ev["rule"]
            and store.minutes_between(e["ts"], ev["ts"]) <= pref("chain_minutes")]

def same_asset(ev):
    """다른 출발지가 같은 자산을 같은 룰로 두드린 최근 이벤트."""
    a = asset_of(ev)["prefix"]
    if a is None: return []
    return [e for e in store.load("events_seen")
            if e["customer"] == ev["customer"] and e["asset"] == a and e["rule"] == ev["rule"]
            and e["src_ip"] != ev["src_ip"] and store.minutes_between(e["ts"], ev["ts"]) <= pref("campaign_minutes")]

def earlier_stage(ev):
    """같은 출발지가 더 낮은 단계로 먼저 탐지됐으면 그 이벤트. (정찰 뒤 침투 같은 흐름)"""
    now = stage_of(ev["rule"])[0]
    low = [e for e in same_source(ev) if e["stage"] < now]
    return low[-1] if low else None

def summary(ev):
    a = asset_of(ev); n, name = stage_of(ev["rule"])
    return {"대상 자산": {"이름": a["name"], "중요도": a["criticality"]},
            "공격 단계": f"{n}단계 {name}",
            "같은 출발지의 다른 탐지": [{"시각": e["ts"], "룰": e["rule"], "단계": ONTO["stages"][str(e["stage"])], "처리": e["action"]} for e in same_source(ev)],
            "같은 자산을 노린 다른 출발지": [{"시각": e["ts"], "출발지": e["src_ip"], "성공 응답": e["success"]} for e in same_asset(ev)]}
