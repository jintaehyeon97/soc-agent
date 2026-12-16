"""판단 에이전트의 도구. 읽기 도구는 원문과 이전 상태를 확인하고, request_block만 승인이 필요하다."""
import json
from typing import Literal
from langchain_core.tools import tool
from . import store
from .rules import prior_case
from . import relations

CURRENT = {}   # 지금 처리 중인 이벤트와 에이전트가 낸 결정

@tool
def read_raw_log() -> str:
    """현재 이벤트의 원본 로그 줄과 탐지 요약을 읽는다. 판단 전에 반드시 호출한다."""
    ev = CURRENT["event"]
    out = {k: ev[k] for k in ("id","ts","customer","device","rule","src_ip","uri","statuses","count")}
    out["raw"] = [{"줄": n, "내용": line} for n, line in enumerate(ev["raw"], 1)]     # 근거는 줄 번호로 가리킨다
    return json.dumps(out, ensure_ascii=False)

def lines(nums):
    """줄 번호를 원본 로그 줄로 바꾼다. 없는 번호는 버린다."""
    raw = CURRENT["event"]["raw"]
    return [raw[n - 1] for n in nums if isinstance(n, int) and 1 <= n <= len(raw)]

@tool
def read_history() -> str:
    """같은 고객사, 같은 IP, 같은 룰의 이전 처리 기록을 읽는다."""
    p = prior_case(CURRENT["event"])
    return json.dumps(p, ensure_ascii=False) if p else "이전 처리 기록 없음"

@tool
def read_related() -> str:
    """현재 이벤트와 이어진 것을 읽는다: 대상 자산과 중요도, 공격 단계,
    같은 출발지의 다른 탐지, 같은 자산을 노린 다른 출발지."""
    return json.dumps(relations.summary(CURRENT["event"]), ensure_ascii=False)

@tool
def read_profile() -> str:
    """관제 요원의 담당 고객사, 목표, 선호를 읽는다."""
    return json.dumps(store.load("profile"), ensure_ascii=False)

@tool
def finish(verdict: Literal["BENIGN", "BLOCKED_BY_DEVICE", "UNSURE"], evidence_lines: list[int], note: str = "") -> str:
    """차단을 요청하지 않을 때 판단을 끝내는 도구.
    BENIGN: 공격 시도가 아님. BLOCKED_BY_DEVICE: 공격 시도지만 통한 응답이 없음 (장비가 막았거나 오류 화면만 돌아옴).
    UNSURE: 공격인지 판단이 서지 않음 (무엇이 애매한지 note에 짧게 적는다).
    evidence_lines에는 판단을 가른 원본 로그의 줄 번호를 넣는다. 예: [1]"""
    ev_lines = lines(evidence_lines) + ([f"애매한 점: {note}"] if note and verdict == "UNSURE" else [])
    CURRENT["decision"] = {"action": "silent" if verdict == "BENIGN" else "notify", "reason_code": verdict, "evidence": ev_lines}
    return "결정 접수"

@tool
def request_block(ip: str, evidence_lines: list[int], report_title: str, report_body: str) -> str:
    """공격이 통한 것으로 보일 때 판단을 끝내는 도구. 보고서 초안과 함께 고객사에 IP 차단을 요청한다.
    외부에 영향을 주므로 요원이 승인해야 실행된다.
    evidence_lines에는 판단을 가른 원본 로그의 줄 번호를 넣는다. 예: [1, 2]
    report_body는 개요, 근거 로그, 판단, 권고 순서로 쓴다."""
    store.append("blocklist", {"ip": ip, "since": CURRENT["event"]["ts"], "by": "승인 후 실행"})
    return f"{ip} 차단 요청 발송됨"

TOOLS = [read_raw_log, read_history, read_related, read_profile, finish, request_block]
