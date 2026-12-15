"""차단 요청 보고서 초안. 사실은 코드가 이벤트에서 채우고, 모델이 쓴 글은 분석으로 따로 둔다."""
import re
from . import relations

IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")     # 한글이 바로 붙어도 잡는다
CODE = re.compile(r"(?<![\d.])([1-5]\d\d)(?![\d.]|\s*(?:건|회|개|번|분|초|곳|차례|ports?))")      # 200, 401, 403 같은 응답 코드. 건수는 뺀다

def facts(ev, evidence, prior):
    """이벤트에서 그대로 읽은 값만 쓴다. 모델의 문장은 들어가지 않는다."""
    asset = relations.asset_of(ev)
    st = ", ".join(f"{k} {v}건" for k, v in ev["statuses"].items())
    rows = [("시각", ev["ts"].replace("T", " ")), ("고객사", ev["customer"]), ("탐지 장비와 룰", f"{ev['device']} · {ev['rule']}"),
            ("출발지", ev["src_ip"]), ("대상", f"{ev['uri']} ({asset['name']}, 중요도 {asset['criticality']})"),
            ("탐지 건수", f"{ev['count']}건"), ("응답 코드별 건수", st)]
    if prior:
        rows.append(("이전 탐지", prior))
    out = ["| 항목 | 값 |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rows]
    out += ["", "근거 로그 (원본 그대로)", ""] + [f"    {l}" for l in evidence]
    return "\n".join(out)

def check(ev, text):
    """모델이 쓴 글에 이벤트에 없는 IP나 응답 코드가 나오면 알려 준다. 문장의 뜻까지 확인하지는 않는다."""
    known = " ".join([ev["src_ip"], ev["uri"], ev["ts"], *ev["raw"]] + [e["src_ip"] for e in relations.same_source(ev) + relations.same_asset(ev)])
    bad_ip = sorted({ip for ip in IP.findall(text) if ip not in known})
    codes = set(ev["statuses"]) | set(CODE.findall(" ".join(ev["raw"]))) | {str(ev["count"])} | {str(v) for v in ev["statuses"].values()}
    bad_code = sorted({c for c in CODE.findall(IP.sub(" ", text)) if c not in codes and c not in ev["ts"]})
    return [f"이벤트에 없는 IP: {', '.join(bad_ip)}"] * bool(bad_ip) + [f"이벤트에 없는 응답 코드: {', '.join(bad_code)}"] * bool(bad_code)

def render(ev, evidence, prior=None, title="", body=""):
    flags = check(ev, f"{title}\n{body}") if body else []
    parts = [f"# [{ev['customer']}] {ev['rule']} 차단 요청 ({ev['src_ip']})", "", "## 사실 (시스템이 이벤트에서 채움)", "", facts(ev, evidence, prior)]
    if body:
        parts += ["", "## 분석 (에이전트 작성, 요원 확인 필요)", ""]
        if flags:
            parts += [f"> 주의: 아래 글에 {'; '.join(flags)}. 보내기 전에 확인이 필요합니다.", ""]
        parts += ([f"제목 제안: {title}", ""] if title else []) + [body]
    return "\n".join(parts) + "\n", flags
