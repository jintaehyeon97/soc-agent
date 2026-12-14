"""Deep Agents 경로 연결 확인용. 실제 모델 대신 정해진 도구 호출을 내는 가짜 모델을 쓴다."""
import json
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from soc import store, pipeline, agent

class Fake(GenericFakeChatModel):
    def bind_tools(self, tools, **kw): return self
tc = lambda i, n, a: {"id": f"c{i}", "name": n, "args": a, "type": "tool_call"}
ev = json.load(open("data/events/dev.json", encoding="utf-8"))[0]
script = iter([
    AIMessage(content="", tool_calls=[tc(1, "read_raw_log", {}), tc(2, "read_history", {}), tc(3, "read_profile", {})]),
    AIMessage(content="", tool_calls=[tc(4, "request_block", {"ip": ev["src_ip"], "evidence": [ev["raw"][0]],
                                                              "report_title": "SQL Injection 분석", "report_body": "근거: " + ev["raw"][0]})]),
    AIMessage(content="처리 완료"),
])
store.reset()
pipeline._agent = agent.build(Fake(messages=script))
r = pipeline.process(ev, judge="agent", human="approve")
print(r["action"], r["reason_code"], r["tools"], r["result"])
print("blocklist:", [b["ip"] for b in store.load("blocklist")])
