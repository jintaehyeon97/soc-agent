"""판단 에이전트 (Deep Agents). 규칙 관문을 통과한 사건만 여기로 온다."""
import os, pathlib
from deepagents import create_deep_agent
from langgraph.checkpoint.memory import MemorySaver
from .tools import TOOLS

PROMPT = (pathlib.Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")

def build(model=None):
    model = model or os.environ.get("SOC_MODEL")   # 예: "google_genai:gemini-3.5-flash-lite"
    if not model:
        raise RuntimeError(
            "SOC_MODEL 환경 변수가 비어 있습니다. 예) google_genai:gemini-3.5-flash-lite "
            "(PowerShell: $env:SOC_MODEL=\"...\", cmd: set SOC_MODEL=...). 설정 방법은 README의 '실행'을 보세요.")
    return create_deep_agent(
        model=model,
        tools=TOOLS, system_prompt=PROMPT,
        interrupt_on={"request_block": True},          # 외부 영향 행동은 승인 후 실행
        checkpointer=MemorySaver())
