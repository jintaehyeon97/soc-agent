"""상태 저장소. state/ 폴더의 JSON 파일이 에이전트의 '이전 상태'다."""
import json, shutil, pathlib, datetime as dt

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEED, STATE, OUT = ROOT/"data/seed", ROOT/"state", ROOT/"outputs"

def reset():
    for d in (STATE, OUT):
        shutil.rmtree(d, ignore_errors=True); d.mkdir(parents=True)
    for f in SEED.glob("*.json"): shutil.copy(f, STATE/f.name)
    save("pending", []); save("events_seen", []); save("rejected_patterns", [])

def load(name): return json.loads((STATE/f"{name}.json").read_text(encoding="utf-8"))
def save(name, obj): (STATE/f"{name}.json").write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
def append(name, item):
    data = load(name); data.append(item); save(name, data)

def trace(rec):
    """실행 기록 한 줄: 입력, 근거, 도구 호출, 최종 행동 또는 침묵 사유."""
    with open(OUT/"trace.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def minutes_between(a, b):
    return abs((dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds()) / 60
