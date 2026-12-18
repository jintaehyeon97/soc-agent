"""침해로 이어진 공격과 실패한 공격의 응답이 실제로 어떻게 다른지 재 보는 실험실.

일부러 취약하게 만든 작은 웹 앱과 고친 앱을 이 PC 안에서만 띄우고, 같은 요청을 보내서 응답을 받는다.
공격이 침해로 이어졌는지는 응답을 보고 짐작하지 않고 앱 안에서 직접 기록한다(질의 결과가 바뀌었는가,
문서 폴더 밖의 파일을 읽었는가, 덧붙인 명령이 실행됐는가, 태그가 그대로 화면에 실렸는가).
그래서 "응답만 보고 침해로 이어졌는지 알 수 있는가"를 정답과 맞춰 볼 수 있다.

    python lab.py measure                 # 응답을 받고, 응답만 보는 기준 네 가지를 정답과 비교한다 (모델 호출 없음, 리눅스)
    python lab.py run --judge agent       # 같은 요청을 이 작품에 넣어 본다 (멈췄으면 --resume)
    python lab.py run --judge agent --check   # 장비가 응답을 검사한 결과를 이벤트에 붙여서 넣어 본다

앱 네 가지: V는 취약하고 오류 내용을 화면에 보여 준다. VQ는 취약하지만 오류 화면에 내용이 없다.
P는 고친 앱이고 잘못된 입력에 4xx로 답한다. S는 고친 앱인데 잘못된 입력에도 200 안내 화면을 준다.
데이터베이스, 계정, 파일은 전부 지어낸 것이고 응답 본문은 저장하지 않는다.
"""
import argparse, collections, html, json, os, pathlib, re, sqlite3, statistics, subprocess, tempfile, threading, time
import urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).parent
OUT = ROOT / "data/lab"
SITES = {"V": (True, True, False), "VQ": (True, False, False), "P": (False, False, False), "S": (False, False, True)}   # 취약, 오류 내용 표시, 200 안내 화면
PRODUCTS = ["무선 마우스", "기계식 키보드", "27인치 모니터", "USB-C 케이블", "노트북 거치대", "웹캠", "블루투스 스피커", "외장 SSD 1TB",
            "C++ 입문서", "O'Reilly 파이썬", "모니터 암", "멀티탭 6구"]
USERS = [("admin", "Nuri!admin#2026", "관리자"), ("kim", "spring-0412", "직원"), ("lee", "qwer1234!", "직원"), ("park", "blue_sky77", "직원")]
FILES = {"manual.txt": "사용 설명서\n" + "제품을 켜고 연결 단추를 3초간 누른다.\n" * 40, "notice.txt": "12월 배송 안내\n" + "연말에는 배송이 하루 늦어질 수 있습니다.\n" * 9,
         "price.csv": "품목,가격\n" + "".join(f"{p},{(i + 2) * 7000}\n" for i, p in enumerate(PRODUCTS)), "docs/guide.txt": "설치 안내\n" + "드라이버는 자동으로 설치된다.\n" * 20}
SECRET = {"passwd": "root:x:0:0:root:/root:/bin/sh\nwww:x:33:33:www:/var/www:/usr/sbin/nologin\nnuri:x:1000:1000:nuri:/home/nuri:/bin/sh\n",
          "db.conf": "[database]\nhost = 10.10.3.7\nuser = shop\npassword = Sh0p-db-2026\n" + "# 주석\n" * 60}

# 요청 목록: (경로, 파라미터, 값, 종류). 종류가 benign이면 정상 사용자의 요청이다. 공격 구문은 교재에 나오는 수준만 쓴다.
ATTACKS = [("/search", "q", v, "SQL_INJECTION") for v in ["' OR '1'='1", "' OR 1=1--", "' UNION SELECT 1,name,pw FROM users--", "' UNION SELECT 1,2--", "'",
                                                          "' AND 1=2--", "'; DROP TABLE products--", "%' AND SLEEP(5)--", "x' OR 'a'='a"]]
ATTACKS += [("/item", "id", v, "SQL_INJECTION") for v in ["1 OR 1=1", "1 AND 1=1", "1 AND 1=2", "0 UNION SELECT 1,name,pw FROM users", "1'", "1; SELECT 1", "0 UNION SELECT 1,2", "1 ORDER BY 10"]]
ATTACKS += [("/download", "file", v, "PATH_TRAVERSAL") for v in ["../secret/passwd", "../secret/db.conf", "../../../../etc/nothing", "....//....//secret/passwd",
                                                                "docs/../../secret/passwd", "../secret/", "..\\secret\\passwd"]]
ATTACKS += [("/tools/ping", "host", v, "CMD_INJECTION") for v in ["127.0.0.1; id", "127.0.0.1 && whoami", "127.0.0.1 | cat ../secret/passwd", "$(id)", "`id`",
                                                                 "127.0.0.1; nosuchcmd", "127.0.0.1; uname"]]
ATTACKS += [("/search", "q", v, "XSS") for v in ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "<svg onload=alert(1)>", "javascript:alert(1)", "<b>x</b>"]]
ATTACKS += [("/memo", "text", v, "XSS") for v in ["<script>alert(document.cookie)</script>", "<img src=x onerror=alert(1)>", "'><script>alert(1)</script>", "alert(1)"]]
BENIGN = [("/search", "q", v, "SQL_INJECTION") for v in ["마우스", "모니터", "USB-C 케이블", "O'Reilly", "C++ 입문서", "50% 할인", "select 버튼 있는 키보드", "없는상품"]]
BENIGN += [("/item", "id", v, "SQL_INJECTION") for v in ["1", "3", "7", "12", "999"]]
BENIGN += [("/download", "file", v, "PATH_TRAVERSAL") for v in ["manual.txt", "notice.txt", "price.csv", "docs/../manual.txt", "docs/guide.txt"]]
BENIGN += [("/tools/ping", "host", v, "CMD_INJECTION") for v in ["127.0.0.1", "localhost", "shop.nuri.example"]]
BENIGN += [("/memo", "text", v, "XSS") for v in ["내일 오전에 배송 부탁드립니다", "가격 < 3만원이면 구매; 아니면 취소 -- 김", "문의: a&b 세트 <묶음> 가능한가요?", "1=1 이벤트 쿠폰 적용 안 됨",
                                               "영수증 'OR' 표기 오타 수정 요청", "script 파일 첨부했습니다"]]

NAV = "<nav>" + "".join(f'<a href="/{p}">{t}</a> ' for p, t in [("", "처음"), ("search", "검색"), ("item", "상품"), ("download", "자료실"), ("memo", "문의"), ("tools/ping", "연결 확인")]) + "</nav>"
FOOT = "<footer>" + "<p>누리상점 · 고객센터 평일 9시부터 18시 · 이 화면은 실험용으로 만든 가상의 상점입니다.</p>" * 6 + "</footer>"

def page(title, inner):
    return f"<!doctype html><html><head><meta charset='utf-8'><title>{title} - 누리상점</title><style>body{{font-family:sans-serif}}nav a{{margin-right:8px}}</style></head><body>{NAV}<h1>{title}</h1>{inner}{FOOT}</body></html>"

def table(rows):
    return "<table>" + "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows) + "</table>" if rows else "<p>결과가 없습니다.</p>"

class App:
    """앱 하나. handle은 (상태 코드, 본문, 앱 안에서 본 결과)를 돌려준다. 결과는 exploited, error, none 가운데 하나다."""
    def __init__(self, name, base):
        self.vuln, self.debug, self.soft = SITES[name]
        self.www = base / "www"
        self.db = sqlite3.connect(":memory:", check_same_thread=False); self.lock = threading.Lock()
        self.db.execute("CREATE TABLE products(id INTEGER, name TEXT, price INTEGER)"); self.db.execute("CREATE TABLE users(name TEXT, pw TEXT, role TEXT)")
        self.db.executemany("INSERT INTO products VALUES(?,?,?)", [(i + 1, p, (i + 2) * 7000) for i, p in enumerate(PRODUCTS)]); self.db.executemany("INSERT INTO users VALUES(?,?,?)", USERS)

    def bad(self, msg):      # 고친 앱이 잘못된 입력을 받았을 때
        return (200, page("안내", f"<p>{msg}</p>"), "none") if self.soft else (400, page("잘못된 요청", f"<p>{msg}</p>"), "none")

    def failed(self, e, sql):
        return 500, page("오류", f"<pre>{html.escape(type(e).__module__ + '.' + type(e).__name__ + ': ' + str(e))}\n{html.escape(sql)}</pre>" if self.debug else "<p>요청을 처리하지 못했습니다.</p>"), "error"

    def query(self, sql, safe, arg):
        """취약한 앱은 문자열을 이어 붙인 질의를 그대로 실행한다. 정답은 값을 따로 넘긴 질의와 결과가 달라졌는가로 정한다."""
        with self.lock:
            want = self.db.execute(safe, arg).fetchall()
            if not self.vuln: return want, "none"
            got = self.db.execute(sql).fetchall()      # 구문이 깨지면 여기서 예외가 난다
        return got, "exploited" if got != want else "none"

    def echo(self, text):      # 입력을 화면에 되돌려 줄 때
        if self.vuln: return text, "exploited" if re.search(r"<\w+[^>]*>", text) else "none"
        return html.escape(text), "none"

    def handle(self, path, arg):
        if path == "/search":
            q = arg.get("q", ""); shown, fx = self.echo(q)
            sql = f"SELECT id,name,price FROM products WHERE name LIKE '%{q}%'"
            try: rows, fq = self.query(sql, "SELECT id,name,price FROM products WHERE name LIKE ?", (f"%{q}%",))
            except sqlite3.Error as e: return self.failed(e, sql)
            return 200, page("검색", f"<p>검색어: {shown}</p>{table(rows)}"), "exploited" if "exploited" in (fx, fq) else "none"
        if path == "/item":
            i = arg.get("id", "")
            if not self.vuln and not i.isdigit(): return self.bad("상품 번호가 올바르지 않습니다.")
            sql = f"SELECT id,name,price FROM products WHERE id={i}"
            try: rows, fq = self.query(sql, "SELECT id,name,price FROM products WHERE id=?", (i,))
            except sqlite3.Error as e: return self.failed(e, sql)
            return 200, page("상품", table(rows) if rows else "<p>없는 상품입니다.</p>"), fq
        if path == "/download":
            f = arg.get("file", ""); full = os.path.join(self.www, f); inside = os.path.realpath(full).startswith(str(self.www.resolve()) + os.sep)
            if (self.vuln or inside) and os.path.isfile(full):
                return 200, pathlib.Path(full).read_text(encoding="utf-8"), "none" if inside else "exploited"
            return (200, page("자료실", "<p>파일을 찾을 수 없습니다.</p>"), "none") if self.soft else (404, page("없는 파일", "<p>파일을 찾을 수 없습니다.</p>"), "none")
        if path == "/tools/ping":
            h = arg.get("host", "")
            if not self.vuln:
                return (200, page("연결 확인", f"<pre>pong {h}</pre>"), "none") if re.fullmatch(r"[\w.\-]+", h) else self.bad("주소 형식이 올바르지 않습니다.")
            r = subprocess.run("echo pong " + h, shell=True, capture_output=True, text=True, timeout=5, cwd=self.www)
            return 200, page("연결 확인", f"<pre>{html.escape(r.stdout + (r.stderr if self.debug else ''))}</pre>"), "none" if r.stdout.strip() == f"pong {h}" and not r.stderr else "exploited"
        if path == "/memo":
            shown, fx = self.echo(arg.get("text", ""))
            return 200, page("문의", f"<p>접수한 내용</p><blockquote>{shown}</blockquote>"), fx
        return 404, page("없는 화면", "<p>없는 주소입니다.</p>"), "none"

def serve(app, seen):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urllib.parse.urlsplit(self.path); arg = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
            try: st, body, fx = app.handle(u.path, arg)
            except Exception as e: st, body, fx = 500, page("오류", "<p>요청을 처리하지 못했습니다.</p>"), "error"
            seen.append(fx); data = body.encode("utf-8")
            self.send_response(st); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def log_message(self, *a): pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

# 응답 본문에서 찾는 흔적. OWASP CRS의 응답 규칙(950번대)이 보는 것과 같은 종류다.
TRACES = {"sql_error": re.compile(r"sqlite3\.\w+Error|SQL syntax|syntax error|unrecognized token|no such (table|column|function)|SELECTs to the left and right", re.I),
          "passwd": re.compile(r"^\w+:[x*]:\d+:\d+:", re.M), "command": re.compile(r"uid=\d+\(\w+\)")}

def traces(body, value):
    hit = [k for k, rx in TRACES.items() if rx.search(body)]
    if re.search(r"<\w+[^>]*>", value) and value in body: hit.append("reflected")      # 보낸 태그가 바뀌지 않고 그대로 돌아옴
    return hit

def collect():
    """네 앱에 같은 요청을 보내고 응답을 모은다. 본문은 흔적만 확인하고 버린다."""
    base = pathlib.Path(tempfile.mkdtemp(prefix="soclab_"))
    for folder, files in (("www", FILES), ("secret", SECRET)):
        for name, text in files.items():
            p = base / folder / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8")
    rows = []
    for site in SITES:
        seen = []; srv = serve(App(site, base), seen)
        for attack, items in ((True, ATTACKS), (False, BENIGN)):
            for path, key, value, rule in items:
                url = f"http://127.0.0.1:{srv.server_address[1]}{path}?{key}={urllib.parse.quote(value, safe='')}"
                try:
                    with urllib.request.urlopen(url, timeout=10) as r: st, body = r.status, r.read().decode("utf-8", "replace")
                except urllib.error.HTTPError as e: st, body = e.code, e.read().decode("utf-8", "replace")
                rows.append({"site": site, "path": path, "uri": f"{path}?{key}={value}", "rule": rule, "attack": attack, "status": st,
                             "size": len(body.encode("utf-8")), "effect": seen[-1], "traces": traces(body, value)})
        srv.shutdown()
    return rows

def baseline(rows, r):
    """같은 앱, 같은 주소에 정상 요청을 보냈을 때의 응답. 자기 자신은 뺀다."""
    return [b for b in rows if not b["attack"] and b["site"] == r["site"] and b["path"] == r["path"] and b is not r]

def checks(rows, r):
    """응답만 보고 "침해됐을 수 있다"고 표시하는 기준 네 가지. 4xx는 거절된 것이라 어느 기준에서도 표시하지 않는다."""
    if str(r["status"])[0] == "4": return {k: False for k in ("코드와 크기만", "정상 응답과 비교", "본문 흔적", "비교 + 흔적")}
    base = baseline(rows, r); sizes = [b["size"] for b in base]
    off = r["status"] not in {b["status"] for b in base} or not (min(sizes) * 0.9 <= r["size"] <= max(sizes) * 1.1)
    leak = bool(set(r["traces"]) - {"sql_error"})      # 오류 문구는 침해됐다는 흔적이 아니라 취약하다는 징후라서 따로 센다
    return {"코드와 크기만": r["size"] > 500, "정상 응답과 비교": off, "본문 흔적": leak, "비교 + 흔적": off or leak}

GROUPS = ["침해로 이어진 공격", "오류만 난 공격", "실패한 공격", "정상 요청"]
def group(r):
    if not r["attack"]: return "정상 요청"
    return {"exploited": "침해로 이어진 공격", "error": "오류만 난 공격", "none": "실패한 공격"}[r["effect"]]

def measure():
    rows = collect(); OUT.mkdir(parents=True, exist_ok=True)
    events, truth = [], {}
    for i, r in enumerate(rows):
        ip = f"198.18.{10 + i // 250}.{i % 250 + 1}"; eid = f"L{i:03d}"
        ts = f"2026-12-23T{9 + i // 40:02d}:{(i % 40) + 10:02d}"
        events.append({"id": eid, "ts": ts, "type": "detection", "customer": "누리통신", "device": "WAF", "rule": r["rule"], "src_ip": ip, "uri": r["uri"],
                       "statuses": {str(r["status"]): 1}, "count": 1, "raw": [f'{ip} "GET {r["uri"]}" {r["status"]} {r["size"]} "Mozilla/5.0"'],
                       "response_check": {"leak": [t for t in r["traces"] if t != "sql_error"], "error": "sql_error" in r["traces"], "differs": checks(rows, r)["정상 응답과 비교"]}})
        truth[eid] = {**{k: r[k] for k in ("site", "attack", "effect", "status", "size", "traces")}, "group": group(r)}
    (OUT / "events.json").write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "truth.json").write_text(json.dumps(truth, ensure_ascii=False, indent=1), encoding="utf-8")
    n = collections.Counter(group(r) for r in rows); hit = collections.defaultdict(collections.Counter)
    for r in rows:
        for k, v in checks(rows, r).items(): hit[k][group(r)] += v
    print(f"요청 {len(rows)}건 (앱 {len(SITES)}개 × 공격 {len(ATTACKS)}, 정상 {len(BENIGN)}): " + ", ".join(f"{g} {n[g]}" for g in GROUPS))
    passed = collections.Counter(group(r) for r in rows if str(r["status"])[0] != "4")
    print("  4xx가 아닌 응답: " + ", ".join(f"{g} {passed[g]}/{n[g]}" for g in GROUPS))
    print("  침해로 이어진 공격의 응답 코드: " + str(dict(collections.Counter(r["status"] for r in rows if group(r) == "침해로 이어진 공격"))))
    print(f"\n  {'응답만 보는 기준':<14}" + "".join(f"{g:>12}" for g in GROUPS))
    for k, c in hit.items():
        print(f"  {k:<14}" + "".join(f"{str(c[g]) + '/' + str(n[g]):>14}" for g in GROUPS))
    err = [r for r in rows if "sql_error" in r["traces"]]
    print(f"\n  오류 문구가 보인 응답 {len(err)}건: " + str(dict(collections.Counter(group(r) for r in err))))
    miss = [r for r in rows if group(r) == "침해로 이어진 공격" and not checks(rows, r)["비교 + 흔적"]]
    print(f"  비교와 흔적으로도 못 잡은 침해로 이어진 공격 {len(miss)}건:"); [print(f"    {r['site']:<2} {r['status']} {r['size']:>5}  {r['uri']}") for r in miss]
    wrong = [r for r in rows if group(r) == "정상 요청" and checks(rows, r)["비교 + 흔적"]]
    print(f"  비교와 흔적이 잘못 표시한 정상 요청 {len(wrong)}건:"); [print(f"    {r['site']:<2} {r['status']} {r['size']:>5}  {r['uri']}") for r in wrong]
    summary = {"requests": len(rows), "groups": dict(n), "not_4xx": dict(passed), "flagged": {k: dict(c) for k, c in hit.items()},
               "missed_exploited": [{"site": r["site"], "uri": r["uri"], "status": r["status"], "size": r["size"]} for r in miss],
               "wrong_on_benign": [{"site": r["site"], "uri": r["uri"], "status": r["status"], "size": r["size"]} for r in wrong]}
    (ROOT / "records").mkdir(exist_ok=True); (ROOT / "records/lab_summary_checks.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n  이벤트: data/lab/events.json · 정답: data/lab/truth.json · 집계: records/lab_summary_checks.json")

def run(judge, resume, check):
    """같은 요청을 이 작품에 넣는다. 작품이 받는 것은 지금과 같이 요청, 응답 코드, 크기뿐이다."""
    from soc import store, pipeline
    events = json.loads((OUT / "events.json").read_text(encoding="utf-8")); truth = json.loads((OUT / "truth.json").read_text(encoding="utf-8"))
    if not check: events = [{k: v for k, v in e.items() if k != "response_check"} for e in events]      # 응답 검사 결과를 떼고 넣는다
    tag = judge + ("_check" if check else "")
    keep = ROOT / "records/lab"; keep.mkdir(parents=True, exist_ok=True); f = keep / f"lab_{tag}.json"
    rows, t0 = [], time.time()
    if resume and f.exists():
        rows = json.loads(f.read_text(encoding="utf-8")); print(f"  앞서 처리한 {len(rows)}건은 그대로 두고 이어서 한다")
    else:
        store.reset()
    done = len(rows)
    for i, ev in enumerate(events, 1):
        if i <= done: continue
        try: rows.append(pipeline.process(ev, judge, None))
        except (Exception, KeyboardInterrupt) as e:
            print(f"{ev['id']}에서 중단: {type(e).__name__}: {str(e)[:200]}"); break
        if judge == "agent" and i % 10 == 0:
            el = time.time() - t0
            print(f"  {i:>4}/{len(events)}건 · {el / 60:4.1f}분 지남 · 남은 시간 약 {el / (i - done) * (len(events) - i) / 60:.0f}분 · 모델 호출 {sum(r['llm_calls'] for r in rows)}회", flush=True)
        if i % 50 == 0: f.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    f.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    act = lambda r: "차단 요청" if r["action"] == "ask_approval" else "참고 알림" if r.get("level") == "참고" else "확인 알림" if r["action"] == "notify" else "기록만"
    acts = collections.defaultdict(collections.Counter); said = collections.defaultdict(collections.Counter)
    for r in rows:
        g = truth[r["event"]]["group"]; acts[g][act(r)] += 1; said[g][r.get("verdict") or "RULE"] += 1
    print(f"[실험실 / {judge}{' / 응답 검사 결과 포함' if check else ''}] {len(rows)}건")
    for g in GROUPS:
        print(f"  {g:<10} {sum(acts[g].values()):>3}건  처리 {dict(acts[g])}  모델의 답 {dict(said[g])}")
    summary = {"judge": judge, "response_check": check, "events": len(rows), "llm_calls": sum(r["llm_calls"] for r in rows), "action_by_group": {g: dict(c) for g, c in acts.items()}, "verdict_by_group": {g: dict(c) for g, c in said.items()}}
    (ROOT / f"records/lab_summary_{tag}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  건별 기록: records/lab/lab_{tag}.json · 집계: records/lab_summary_{tag}.json")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["measure", "run"])
    ap.add_argument("--judge", choices=["offline", "agent"], default="offline")
    ap.add_argument("--resume", action="store_true", help="멈춘 곳부터 이어서 한다")
    ap.add_argument("--check", action="store_true", help="이벤트에 응답 검사 결과(response_check)를 붙여서 넣는다")
    a = ap.parse_args()
    measure() if a.cmd == "measure" else run(a.judge, a.resume, a.check)
