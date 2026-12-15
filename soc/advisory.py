"""주의보. 요원이 등록한 긴급 보안 공지에 해당하는 이벤트를 따로 다룬다.

- 첫 탐지는 장비가 막았더라도 알린다. 그 뒤의 차단된 시도는 기록만 한다.
- 요원이 사전 승인을 켜 두면, 조건에 맞는 차단 요청은 건마다 묻지 않고 보낸다. 건수 상한과 기간이 있다.
"""
import os
from . import store

OFF = os.environ.get("SOC_NO_ADVISORY") == "1"    # 주의보를 쓰지 않았을 때와 비교하기 위한 스위치

def all_():
    return store.load("advisories")

def match(ev):
    """이벤트가 해당하는, 아직 기간이 남은 주의보."""
    if OFF or ev.get("type") != "detection":
        return None
    for a in all_():
        if (a["customer"] == ev["customer"] and a["since"] <= ev["ts"] <= a["until"]
                and (ev.get("uri") or "").startswith(a["prefix"]) and ("*" in a["rules"] or ev["rule"] in a["rules"])):
            return a
    return None

def register(ev):
    """요원이 주의보를 새로 등록하거나, 같은 이름의 주의보 설정을 바꾼다."""
    items = all_()
    new = {k: ev[k] for k in ("name", "customer", "prefix", "rules", "until", "auto_block", "max_auto")}
    old = next((a for a in items if a["name"] == ev["name"]), None)
    if old:
        old.update(new)
    else:
        items.append({**new, "since": ev["ts"], "hits": 0, "sources": [], "auto_used": [], "auto_count": 0})
    store.save("advisories", items)
    auto = f"사전 승인 켬 (상한 {ev['max_auto']}건)" if ev["auto_block"] else "사전 승인 끔"
    return f"주의보 {ev['name']} {'변경' if old else '등록'}: {ev['customer']} {ev['prefix']} · {ev['until'].replace('T', ' ')}까지 · {auto}"

def bump(name, ev, auto=False):
    """주의보에 해당한 이벤트와 출발지, 사전 승인으로 차단한 출발지를 센다."""
    items = all_()
    for a in items:
        if a["name"] == name:
            a["hits"] += 1
            if ev["src_ip"] not in a["sources"]: a["sources"].append(ev["src_ip"])
            if auto:
                a["auto_used"].append(ev["src_ip"]); a["auto_count"] += 1
    store.save("advisories", items)

def can_auto(a):
    # 상한은 사전 승인으로 실행한 횟수로 센다. 나중에 해제된 건이 있어도 다시 늘어나지 않는다.
    return bool(a and a["auto_block"] and a["auto_count"] < a["max_auto"])

def release(ip):
    """정정이 들어온 출발지를 사전 승인 차단 목록에서 뺀다."""
    items = all_()
    for a in items:
        a["auto_used"] = [x for x in a["auto_used"] if x != ip]
    store.save("advisories", items)

def handover_lines():
    out = []
    for a in all_():
        if not a["hits"]:
            continue
        out.append(f"- {a['name']} ({a['customer']} {a['prefix']}): 해당 이벤트 {a['hits']}건, 출발지 {len(a['sources'])}곳")
        if a["auto_used"]:
            out.append(f"  - 사전 승인으로 차단한 출발지 {len(a['auto_used'])}곳, 확인 필요: {', '.join(a['auto_used'])}")
    return out
