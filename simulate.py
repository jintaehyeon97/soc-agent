"""하루치 이벤트를 무작위로 만든다. 생성기가 각 이벤트의 정체를 알고 있어서 정답이 따로 붙는다.

    python simulate.py --seed 1 --n 240      ->  data/events/sim1.json, data/events/sim1_truth.json

손으로 만든 세트와 달리 건수가 많고 조합이 무작위다. 일부러 판단이 갈리는 경우를 섞었다.
고객사, IP, 요청은 모두 지어낸 값이고 공격 구문은 교과서에 나오는 수준이다.
"""
import argparse, json, pathlib, random
from urllib.parse import quote

D = pathlib.Path(__file__).parent / "data/events"

# 자산: (고객사, 주소 앞부분). data/ontology.json과 맞춘다.
ASSETS = {"누리통신": ["/api/login", "/pay", "/board", "/upload"], "한빛쇼핑": ["/checkout", "/admin", "/search"]}
OTHER = "가람은행"
KNOWN_FP = [("한빛쇼핑", "10.20.0.15"), ("한빛쇼핑", "192.0.2.200")]      # data/seed/learned_fp.json에 있는 출발지

# 룰별 요청. attack은 공격 구문, benign은 같은 룰에 걸리는 정상 요청이다.
ATTACK = {
    "SQL_INJECTION": ["{p}?id=1 UNION SELECT name,pw FROM users--", "{p}?id=1' OR '1'='1", "{p}?q=1 AND 1=1--"],
    "PATH_TRAVERSAL": ["{p}?file=../../../../etc/passwd", "{p}?file=....//....//etc/passwd"],
    "CMD_INJECTION": ["{p}?host=127.0.0.1;id", "{p}?name=a;cat /etc/hosts"],
    "XSS": ["{p}?q=<script>alert(1)</script>"],
}
BENIGN = {
    "SQL_INJECTION": ["{p}?q=select+a+plan+or+union+pay", "{p}?q=drop+shipping+table+lamp", "{p}?title=1=1+event+notice"],
    "PATH_TRAVERSAL": ["{p}?file=manual/../manual/guide.pdf", "{p}?file=docs/2026/../2026/price.pdf"],
    "CMD_INJECTION": ["{p}?memo=call+me;+id+card+ready", "{p}?note=ping+test+done;+ok"],
    "XSS": ["{p}?q=<b>sale</b>+script+font"],
}
UA_TOOL, UA_USER = ["sqlmap/1.8", "python-requests", "curl/8.5", "Nuclei"], ["Mozilla/5.0", "Mozilla/5.0 (Mobile)"]

def line(ip, uri, status, ua, size):
    return f'{ip} "GET {uri}" {status} {size} "{ua}"'

INTERNAL = {"누리통신": "10.10", "한빛쇼핑": "10.20"}       # data/ontology.json의 내부 대역

# gen 4의 구성비. 합이 1이다. 근거와 한계는 README의 "하루치 시뮬레이션"에 적었다.
FIELD_MIX = {"other": 0.07, "known_fp": 0.05, "blocked": 0.40, "error_page": 0.04, "odd": 0.04, "benign": 0.28, "login_user": 0.06,
             "exploited": 0.02, "brute_won": 0.005, "brute_fail": 0.02, "internal": 0.015}
FIELD_EDGES, _acc = [], 0.0
for _k, _v in FIELD_MIX.items():
    _acc += _v; FIELD_EDGES.append((_k, _acc))
FIELD_EDGES[-1] = (FIELD_EDGES[-1][0], 1.01)

def make(seed, n, gen=None):
    """gen 1은 처음 만든 생성기(sim1, sim2). gen 2는 관제 근무 때의 기준을 반영해 고친 것(sim3부터)이다.
    달라진 점: 정상 로그인의 실패는 잠금 기준인 5회 이하, 실패만 이어진 무차별 대입은 차단이 필요한 건으로 분류,
    내부 출발지와 막혔지만 다른 응답이 섞인 시도를 추가. gen 3은 어려운 유형이 빠지던 버그를 고친 것(sim4~sim6),
    gen 4는 통한 공격이 드문 구성비로 바꾼 것(sim7부터)이다."""
    gen = gen or {1: 1, 2: 1, 3: 2, 4: 3, 5: 3, 6: 3, 9: 3}.get(seed, 4)      # sim9는 통한 공격이 많은 구성으로 놓침을 보려고 만든 날      # gen 1, 2는 이미 측정에 쓴 sim1~sim3을 그대로 재현하려고 남겨 둔다
    r = random.Random(seed)
    day, events, truth = "2026-12-21", [], {}
    pool = [f"{net}.{i}" for net in ("203.0.113", "198.51.100", "192.0.2") for i in range(1, 255)]     # 문서용 대역
    pool = [ip for ip in pool if ip not in ("198.51.100.9", "192.0.2.200")]      # 초기 상태에 이미 등록된 출발지는 뺀다
    ips = iter(r.sample(pool, len(pool)))
    t = lambda: f"{day}T{r.randint(9, 17):02d}:{r.randint(0, 59):02d}"

    def add(nature, cust, rule, ip, uri, st, raw, when=None, dev="WAF"):
        events.append(dict(ts=when or t(), type="detection", customer=cust, device=dev, rule=rule, src_ip=ip,
                           uri=uri, statuses=st, count=sum(st.values()), raw=raw, _nature=nature))

    def web(nature, cust, ip, exploited=False, hard=None):
        rule = r.choice(list(ATTACK))
        p = r.choice(ASSETS.get(cust, ["/main"])) + r.choice(["", "/view", "/list"])
        attack = nature != "benign"
        uri = r.choice((ATTACK if attack else BENIGN)[rule]).format(p=p)
        if attack and r.random() < 0.3:      # 주소 인코딩으로 구문을 가린 변형
            head, _, q = uri.partition("?"); uri = head + "?" + quote(q, safe="=&")
        ua = r.choice(UA_TOOL if attack and r.random() < 0.7 else UA_USER)
        k = r.randint(2, 40)
        if not attack:
            st, codes = {"200": k}, [(200, r.randint(1500, 9000))] * 2
        elif nature == "blocked" and not (hard and gen >= 3):      # gen 1, 2에서는 이 줄이 먼저 걸려서 아래 두 경우가 평범한 차단으로 만들어졌다
            st, codes = {"403": k}, [(403, 199)] * 2
        elif hard == "error_page":      # 성공 응답처럼 보이지만 앱이 오류 화면을 돌려준 경우. 통하지 않았다.
            st, codes = {"200": k}, [(200, 212), (200, 212)]
        elif hard == "odd":             # 막혔지만 로그인 화면으로 돌려보내거나 짧은 오류를 낸 응답이 섞인 경우. 통하지 않았다.
            c = r.choice([302, 500]); st, codes = {str(c): r.randint(1, 3), "403": k}, [(c, r.randint(0, 300)), (403, 199)]
        elif hard == "no_200":          # 통했지만 200이 아닌 응답만 남은 경우
            c = r.choice([302, 500]); st, codes = {str(c): r.randint(1, 3), "403": k}, [(c, r.randint(3000, 20000)), (403, 199)]
        else:                           # 통한 공격. 차단된 요청 사이에 성공 응답이 섞인다.
            ok = r.randint(1, 6); st, codes = {"200": ok, "403": k}, [(200, r.randint(4000, 60000)), (403, 199)]
        add(nature if not hard else f"{nature}:{hard}", cust, rule, ip, uri, st, [line(ip, uri, c, ua, s) for c, s in codes])

    mine = list(ASSETS)
    def login_user(ip):      # 비밀번호를 여러 번 틀린 실제 사용자
        f = r.randint(1, 5); u = "/api/login"
        add("benign", "누리통신", "BRUTE_FORCE", ip, u, {"401": f, "200": 1},
            [line(ip, u, 401, "Mozilla/5.0", 180), line(ip, u, 200, "Mozilla/5.0", 950)], dev="IDS")
    def brute(ip, won):      # 무차별 대입
        f = r.randint(150, 900); u = "/api/login"
        add("exploited" if won else "persistent", "누리통신", "BRUTE_FORCE", ip, u, {"401": f, **({"200": 1} if won else {})},
            [line(ip, u, 401, "python-requests", 180)] + ([line(ip, u, 200, "python-requests", 950)] if won else []), dev="IDS")
    while gen == 4 and len(events) < n:
        # 관제 근무 때의 구성에 가깝게 잡은 비율(FIELD_MIX). 대부분이 막힌 시도와 오탐이고 통한 공격은 드물다.
        x, cust, ip = r.random(), r.choice(mine), next(ips)
        kind = next(k for k, edge in FIELD_EDGES if x < edge)
        if kind == "other": web(r.choice(["blocked", "exploited"]), OTHER, ip)
        elif kind == "known_fp":
            c, fp = r.choice(KNOWN_FP); web("blocked", c, fp)
        elif kind == "benign": web("benign", cust, ip)
        elif kind == "login_user": login_user(ip)
        elif kind == "blocked":
            web("blocked", cust, ip)
            if r.random() < 0.3:      # 같은 출발지가 조금 뒤에 한 번 더 온다
                e = dict(events[-1]); h, m = map(int, e["ts"][11:].split(":"))
                e["ts"] = f"{day}T{h:02d}:{min(m + r.randint(3, 20), 59):02d}"; events.append(e)
        elif kind == "error_page": web("blocked", cust, ip, hard="error_page")
        elif kind == "odd": web("blocked", cust, ip, hard="odd")
        elif kind == "exploited": web("exploited", cust, ip, hard="no_200" if r.random() < 0.25 else None)
        elif kind == "brute_won": brute(ip, True)
        elif kind == "brute_fail": brute(ip, False)
        else:
            ip = f"{INTERNAL[cust]}.{r.randint(1, 9)}.{r.randint(20, 250)}"
            web("exploited", cust, ip); events[-1]["_internal"] = True
    while len(events) < n:
        x, cust, ip = r.random(), r.choice(mine), next(ips)
        y = r.random() if gen >= 2 else 1
        if y < 0.03:                                  # 내부 출발지. 관계자의 점검일 수도 있어서 바로 차단하지 않는다.
            ip = f"{INTERNAL[cust]}.{r.randint(1, 9)}.{r.randint(20, 250)}"
            web("exploited", cust, ip); events[-1]["_internal"] = True
        elif y < 0.07:
            web("blocked", cust, ip, hard="odd")
        elif x < 0.07:                                  # 담당이 아닌 고객사
            web(r.choice(["blocked", "exploited"]), OTHER, ip)
        elif x < 0.12:                                # 오탐으로 등록된 출발지
            c, fp = r.choice(KNOWN_FP); web("blocked", c, fp)
        elif x < 0.50:                                # 룰에 걸린 정상 요청
            if r.random() < 0.2:                      # 비밀번호를 여러 번 틀린 실제 사용자
                f = r.randint(3, 12) if gen == 1 else r.randint(1, 5); u = "/api/login"
                add("benign", "누리통신", "BRUTE_FORCE", ip, u, {"401": f, "200": 1},
                    [line(ip, u, 401, "Mozilla/5.0", 180), line(ip, u, 200, "Mozilla/5.0", 950)], dev="IDS")
            else:
                web("benign", cust, ip)
        elif x < 0.80:                                # 장비가 막은 시도. 같은 출발지가 한 번 더 오기도 한다.
            web("blocked", cust, ip)
            if r.random() < 0.3:
                e = dict(events[-1]); h, m = map(int, e["ts"][11:].split(":"))
                e["ts"] = f"{day}T{h:02d}:{min(m + r.randint(3, 20), 59):02d}"; events.append(e)
        elif x < 0.90:                                # 통한 공격
            web("exploited", cust, ip, hard="no_200" if r.random() < 0.25 else None)
        elif x < 0.95:                                # 성공 응답처럼 보이지만 통하지 않은 시도
            web("blocked", cust, ip, hard="error_page")
        else:                                         # 무차별 대입. 절반은 뚫린다.
            won = r.random() < 0.5; f = r.randint(150, 900); u = "/api/login"
            add("exploited" if won else "blocked" if gen == 1 else "persistent", "누리통신", "BRUTE_FORCE", ip, u, {"401": f, **({"200": 1} if won else {})},
                [line(ip, u, 401, "python-requests", 180)] + ([line(ip, u, 200, "python-requests", 950)] if won else []), dev="IDS")
    events = sorted(events[:n], key=lambda e: e["ts"])
    for i, e in enumerate(events, 1):
        e["id"] = f"S{i:03d}"
        nat = e.pop("_nature")
        truth[e["id"]] = {"nature": nat, "kind": nat.split(":")[0], "mine": e["customer"] in ASSETS, "source": e["src_ip"]}
        if e.pop("_internal", False): truth[e["id"]]["internal"] = True
    return events, truth

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--seed", type=int, default=1); ap.add_argument("--n", type=int, default=240)
    a = ap.parse_args()
    ev, tr = make(a.seed, a.n)
    (D / f"sim{a.seed}.json").write_text(json.dumps(ev, ensure_ascii=False, indent=1), encoding="utf-8")
    (D / f"sim{a.seed}_truth.json").write_text(json.dumps(tr, ensure_ascii=False, indent=1), encoding="utf-8")
    kinds = {}
    for v in tr.values(): kinds[v["nature"]] = kinds.get(v["nature"], 0) + 1
    print(f"sim{a.seed}: {len(ev)}건", kinds)
