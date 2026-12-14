"""판단 에이전트 (Deep Agents). 규칙 관문을 통과한 사건만 여기로 온다."""
import os, pathlib
from deepagents import create_deep_agent
from langgraph.checkpoint.memory import MemorySaver
from .tools import TOOLS

PROMPT = (pathlib.Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")

def build(model=None):
    return create_deep_agent(
        model=model or os.environ.get("SOC_MODEL"),   # 예: "openai:gpt-4.1-mini", "google_genai:gemini-3.5-flash"
        tools=TOOLS, system_prompt=PROMPT,
        interrupt_on={"request_block": True},          # 외부 영향 행동은 승인 후 실행
        checkpointer=MemorySaver())
