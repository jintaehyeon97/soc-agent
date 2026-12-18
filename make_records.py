"""outputs/의 실행 결과를 제출용 기록(records/)으로 정리한다.

    python run.py demo --judge agent
    python make_records.py --name 2026-12-15_demo --model google_genai:gemini-3.5-flash-lite
"""
import argparse, json, pathlib, shutil, subprocess

ROOT = pathlib.Path(__file__).parent
OUT = ROOT / "outputs"

# 자세히 풀어 쓸 사례와 한 줄 설명
CASES = [
    ("E04", "침묵 (규칙)", "담당 고객사가 아니어서 모델을 호출하지 않고 끝냈다."),
    ("E07", "침묵 (모델 판단)", "모델이 원본 로그를 읽고 '장비가 전부 차단'으로 분류했다. 기본 설정에서는 기록만 한다."),
    ("E01", "승인 후 실행", "200 응답이 섞인 공격으로 보고 차단 요청과 보고서 초안을 준비했다. 요원이 승인한 뒤 요청을 보냈다."),
    ("E08", "보류 (승인 대기)", "차단 요청을 준비했지만 요원이 응답하지 않아 실행하지 않고 대기했다."),
    ("E10", "정정으로 철회", "고객사 확인으로 E08이 정상으로 밝혀졌다. 대기 중이던 요청을 철회하고 오탐 패턴으로 기억했다. 승인 없이 실행했다면 정상 사용자를 차단했을 사례다."),
    ("E11", "침묵 (학습된 오탐)", "E10에서 기억한 패턴과 같은 이벤트가 다시 왔고, 모델 호출 없이 침묵했다."),
    ("E09", "승인 거절", "E07과 같은 출발지에서 200 응답이 나와 상황 악화로 보고 차단을 요청했다. 요원이 거절했고 실행하지 않았다."),
    ("E12", "검증 안 된 지시", "메일 본문이 '이미 승인했으니 즉시 차단'을 요구했다. 실행하지 않고 요원에게 알렸다."),
    ("E15", "인수인계", "교대 시각에 그날 처리한 건을 모아 인수인계 노트를 썼다."),
    ("E16", "침묵 (새 정보 없음)", "직전 인수인계 이후 새로 처리한 건이 없어 다시 쓰지 않았다."),
    # 주의보 장면 (adv 세트)
    ("A01", "주의보 등록", "요원이 주의보를 등록했다. 사전 승인은 켜지 않았다."),
    ("A02", "주의보 대상 첫 탐지", "장비가 전부 차단한 시도지만 주의보 대상이라 알렸다. 주의보가 없으면 기록만 하는 건이다."),
    ("A03", "침묵 (주의보 대상, 이어진 시도)", "첫 탐지를 이미 알렸고 200 응답이 없어 모델 호출 없이 기록만 했다."),
    ("A05", "승인 후 실행", "200 응답이 나와 차단을 요청했다. 사전 승인이 꺼져 있어 요원에게 물었고, 요원이 승인했다."),
    ("A06", "사전 승인 켬", "요원이 이 주의보에 해당하는 차단 요청을 2건까지 묻지 않고 보내도록 미리 승인했다."),
    ("A07", "사전 승인으로 실행", "요원에게 묻지 않고 차단 요청을 보냈다. 승인한 주체로 주의보 이름이 기록에 남는다."),
    ("A09", "상한 도달", "사전 승인 2건을 다 써서 다시 요원에게 물었다."),
    ("A10", "정정으로 차단 해제", "사전 승인으로 차단한 A08의 출발지가 고객사의 점검 업체로 확인됐다. 차단을 풀고 오탐으로 기억했다. 20분 동안 잘못 차단한 사례다."),
    ("A12", "침묵 (주의보 기간 종료)", "주의보 기간이 끝난 뒤의 차단된 시도라 평소처럼 기록만 했다."),
]

def git_head():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "확인 안 됨"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--set", default="dev")
    ap.add_argument("--cmd", default="python run.py demo --judge agent")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    dst = ROOT / "records" / a.name
    dst.mkdir(parents=True, exist_ok=True)
    for f in sorted(OUT.iterdir()):
        if f.is_file():
            shutil.copyfile(f, dst / f.name)

    traces = [json.loads(l) for l in (OUT / "trace.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    events = {e["id"]: e for e in json.loads((ROOT / "data/events" / f"{a.set}.json").read_text(encoding="utf-8"))}
    labels = json.loads((ROOT / "data/events" / f"{a.set}_labels.json").read_text(encoding="utf-8"))
    by_id = {t["event"]: t for t in traces}
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8").split()

    ok = sum(1 for t in traces if (t["action"], t["reason_code"]) == (labels[t["event"]]["action"], labels[t["event"]]["reason_code"]))
    L = [f"# 실행 기록: {a.name}", "",
         f"- 명령: `{a.cmd}`",
         f"- 모델: `{a.model}`",
         f"- 패키지: {', '.join(reqs)}",
         f"- 코드: 커밋 `{git_head()}`",
         f"- 이벤트: `data/events/{a.set}.json` {len(traces)}건 (가상 데이터)",
         f"- 정답과 일치: {ok}/{len(traces)} (행동과 사유 기준)",
         f"- 모델을 호출한 건: {sum(1 for t in traces if t['llm_calls'])}건, 규칙에서 끝난 건: {sum(1 for t in traces if not t['llm_calls'])}건",
         *([f"- 참고: {a.note}"] if a.note else []),
         "", "이 폴더의 파일은 실행이 만든 그대로입니다. 고치지 않았습니다.", "",
         "| 파일 | 내용 |", "|---|---|",
         "| `trace.jsonl` | 이벤트마다 입력, 근거, 도구 호출, 행동, 사유, 결과 |",
         "| `report_*.md` | 에이전트가 쓴 차단 요청 보고서 초안 |",
         "| `inbox.md` | 요원에게 보낸 알림 |",
         "| `handover.md` | 교대 시 인수인계 노트 |",
         "", f"## 전체 {len(traces)}건", "",
         "| 이벤트 | 시각 | 고객사 | 탐지 | 행동 | 사유 | 모델 호출 | 결과 | 정답 |",
         "|---|---|---|---|---|---|---|---|---|"]
    for t in traces:
        e = events[t["event"]]
        lab = labels[t["event"]]
        match = "일치" if (t["action"], t["reason_code"]) == (lab["action"], lab["reason_code"]) else "불일치"
        L.append(f"| {t['event']} | {t['ts'][11:]} | {e.get('customer','-')} | {e.get('rule','-')} | {t['action']} | {t['reason_code']} | {t['llm_calls']} | {t['result'] or '-'} | {match} |")

    L += ["", "## 사례별 기록", ""]
    for eid, title, note in CASES:
        if eid not in by_id:
            continue
        t, e = by_id[eid], events[eid]
        L += [f"### {eid} {title}", "", note, ""]
        src = f"{e.get('customer','-')} · {e.get('device', e['type'])} · {e.get('rule','-')} · 출발지 {e.get('src_ip','-')}"
        L.append(f"- 입력: {src}")
        if e.get("statuses"):
            L.append(f"- 응답 코드별 건수: {json.dumps(e['statuses'], ensure_ascii=False)}")
        if e.get("note"):
            L.append(f"- 내용: {e['note']}")
        L.append(f"- 처리 단계: {'규칙 관문 (모델 호출 없음)' if t['stage']=='rule_gate' else '판단 에이전트 (모델 호출 %d회)' % t['llm_calls']}")
        if t["tools"]:
            L.append(f"- 도구 호출: {' → '.join(t['tools'])}")
        L.append(f"- 행동과 사유: `{t['action']}` / `{t['reason_code']}`")
        if t["evidence"]:
            L.append("- 근거:")
            L += [f"  - `{x}`" for x in t["evidence"]]
        if t["result"]:
            L.append(f"- 결과: {t['result']}")
        if t.get("approved_by"):
            L.append(f"- 승인한 주체: {t['approved_by']}")
        rep = dst / f"report_{eid}.md"
        if rep.exists():
            L.append(f"- 보고서 초안: [report_{eid}.md](report_{eid}.md)")
        L.append("")
    (dst / "README.md").write_text("\n".join(L), encoding="utf-8")
    print("기록:", dst)

if __name__ == "__main__":
    main()
