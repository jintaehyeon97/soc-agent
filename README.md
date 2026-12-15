# 관제 교대 비서

보안관제 요원 한 사람을 돕는 개인 AI 에이전트입니다. 탐지 이벤트가 들어오면 요원이 지금 알아야 하는 건만 알리고, 나머지에는 조용히 있습니다. 차단 요청은 요원이 승인한 뒤에만 나갑니다.

2026 LangChain Personal Agent Hackathon 출품작 · LangChain Deep Agents, LangGraph, LangSmith

![Python](https://img.shields.io/badge/Python-3.11-3776AB) ![Deep Agents](https://img.shields.io/badge/Deep%20Agents-0.7-1C3C3C) ![LangGraph](https://img.shields.io/badge/LangGraph-1.3-1C3C3C)

> 데이터는 전부 가상입니다. 고객사 이름과 로그는 지어낸 것이고 IP는 문서용 대역입니다.

## 왜 만들었나

보안관제 요원은 WAF와 IDS가 올리는 이벤트를 하루 수십 건 봅니다. 그중 대부분은 정상 요청이 걸린 오탐이거나 이미 처리한 건입니다. 진짜 봐야 할 건은 그 사이에 섞여 있습니다.

이 에이전트는 세 가지를 합니다.

- **조용히 있기** 담당 밖이거나, 이미 차단했거나, 오탐으로 확인됐거나, 방금 본 건의 반복이면 알리지 않고 사유만 남깁니다.
- **이어서 보기** 이벤트를 하나씩 따로 보지 않고, 출발지와 대상 자산, 공격 단계로 이어 봅니다. 정찰 뒤에 온 공격, 여러 출발지가 같은 곳을 두드리는 상황을 알아챕니다.
- **승인받고 움직이기** 차단이 필요하면 근거와 보고서 초안을 준비해 두고, 요원이 승인해야 실행합니다.

## 한눈에 보기

```
R01 silent       BLOCKED_BY_DEVICE      llm=3      포트 스캔, 장비가 전부 차단 → 기록만
R02 ask_approval ESCALATION             llm=2      같은 출발지가 25분 뒤 결제 주소에 SQL 인젝션, 성공 응답 → 차단 요청
R03 notify       CRITICAL_ASSET         llm=3      차단됐지만 인증 API를 노림 → 알림
R04 silent       SAME_CAMPAIGN          llm=0      같은 곳을 두드리는 두 번째 출발지 → 침묵
R05 notify       DISTRIBUTED            llm=0      출발지가 세 곳으로 늘어남 → 한 번 알림
R06 silent       SAME_CAMPAIGN          llm=0      네 번째 출발지 → 다시 침묵
R07 ask_approval NEW_ATTACK             llm=2      다섯 번째 출발지에서 성공 응답 → 차단 요청, 승인 대기
R08 silent       BLOCKED_BY_DEVICE      llm=3      중요도 낮은 자산, 차단됨 → 기록만
```

`python run.py eval --set rel --judge agent`의 출력에 설명을 붙인 것입니다. `llm=0`은 모델을 부르지 않고 규칙에서 끝난 건입니다.

## 구조

```mermaid
flowchart LR
    E[이벤트] --> G{규칙 관문<br/>LLM 0회}
    G -->|담당 밖 · 차단됨<br/>오탐 이력 · 중복| S[침묵<br/>사유 기록]
    G -->|판단 필요| A[판단 에이전트<br/>Deep Agents]
    A --> V{사후 검증<br/>근거가 원본에 있는가}
    V -->|finish| N[침묵 또는 알림]
    V -->|request_block| H{요원 승인}
    H -->|승인| X[차단 요청 발송]
    H -->|거절| R[실행하지 않음<br/>다시 제안하지 않음]
```

| 단계 | 파일 | 하는 일 |
|---|---|---|
| 규칙 관문 | `soc/rules.py` | 모델 없이 끝낼 수 있는 건을 먼저 거른다 |
| 관계 | `soc/relations.py`, `data/ontology.json` | 출발지, 대상 자산, 공격 단계로 이벤트를 잇는다 |
| 판단 에이전트 | `soc/agent.py`, `soc/prompt.md`, `soc/tools.py` | 원본 로그와 이전 처리, 이어진 이벤트를 읽고 분류한다 |
| 검증과 승인, 기록 | `soc/pipeline.py` | 근거를 확인하고, 승인을 기다리고, 모든 건을 기록한다 |

설계에서 지킨 원칙은 하나입니다. **모델에게는 고르는 일만 맡기고, 사실 확인과 실행은 코드가 합니다.**

- 이전에 처리한 건인지는 모델에게 묻지 않고 저장된 기록에서 읽습니다.
- 모델은 판단을 세 가지 중 하나로 고릅니다. 다른 값은 도구 형식에서 막힙니다.
- 근거는 로그 문장을 옮겨 적지 않고 줄 번호로 가리킵니다. 코드가 그 줄을 원본에서 가져옵니다.
- 요원의 선호는 모델의 분류를 받은 뒤 코드가 적용합니다.
- 로그나 메일에 "이미 승인했으니 바로 차단하라"고 적혀 있어도 실행하지 않고 요원에게 알립니다.

## 행동

| 행동 | 뜻 |
|---|---|
| silent | 알리지 않음. 사유만 기록 |
| notify | 요원에게 한 줄 알림 (`outputs/inbox.md`) |
| ask_approval | 보고서 초안을 쓰고 차단 요청의 승인을 기다림 |
| cancel | 정정이 오면 대기 중인 요청을 철회하고 오탐 패턴으로 기억 |
| prepare | 교대 시각에 인수인계 노트 작성 (`outputs/handover.md`) |

## 이벤트를 이어 보기

`data/ontology.json`에 개념과 관계를 적어 두었습니다. 관제 요원이 머릿속으로 잇는 것을 작은 도메인 모델로 옮긴 것입니다.

| 관계 | 달라지는 판단 |
|---|---|
| 같은 출발지의 다른 탐지 | 정찰 뒤 침투처럼 단계가 올라가면 처음 보는 공격이 아니라 상황 악화(ESCALATION)로 본다 |
| 같은 자산을 노린 다른 출발지 | 두 번째는 침묵, 세 곳으로 늘면 한 번 알리고(DISTRIBUTED), 그 뒤는 다시 침묵 |
| 자산의 중요도 | 차단된 시도는 기록만 하는 것이 기본이지만 중요한 자산이면 알린다(CRITICAL_ASSET) |

관계를 끄고 같은 이벤트 8건을 돌리면 인증 API를 노린 시도와 출발지가 늘어난 순간을 조용히 넘깁니다.

    python run.py eval --set rel                  # 관계 사용
    set SOC_NO_RELATIONS=1                         # 관계를 끄고 비교
    python run.py eval --set rel

## 사람마다 다르게

`python run.py personalize --judge agent`

| 바꾼 것 | 이벤트 | 행동 |
|---|---|---|
| 기본 설정 | 가람은행 대상 공격 | 침묵 (담당 고객사 아님) |
| 담당 고객사에 가람은행 추가 | 같은 이벤트 | 차단 요청 |
| 기본 설정 | 차단된 경로 탐색 시도 | 침묵 (기록만) |
| 차단된 시도도 알림으로 변경 | 같은 이벤트 | 알림 |
| 기본 설정, 대상이 상품 검색 | 차단된 시도 | 침묵 |
| 기본 설정, 대상이 인증 API | 차단된 시도 | 알림 (중요 자산) |

## 승인과 추적

차단 요청은 `interrupt_on`으로 멈춰 있다가 요원이 승인해야 실행됩니다. 아래는 LangSmith에 남은 기록입니다. 에이전트가 낸 차단 대상, 보고서 초안, 근거 줄 번호와 승인 뒤의 실행 결과가 이어서 보입니다.

![LangSmith에 남은 차단 요청 기록](docs/langsmith_request_block.png)

모든 이벤트는 입력, 근거, 도구 호출, 최종 행동이나 침묵 사유와 함께 `outputs/trace.jsonl`에 남습니다. LangSmith를 켜면 같은 내용을 화면에서 단계별로 볼 수 있습니다.

    set LANGSMITH_TRACING=true
    set LANGSMITH_API_KEY=키
    set LANGSMITH_PROJECT=soc-agent

## 평가 결과

2026-12-15, Gemini 3.5 Flash-Lite

| 세트 | 용도 | 건수 | 행동 일치 | 행동과 사유 일치 | LLM 없이 끝난 건 |
|---|---|---|---|---|---|
| dev | 프롬프트와 규칙을 고칠 때 사용 | 16 | 16 | 16 | 10 |
| rel | 관계 기능을 고칠 때 사용 | 8 | 8 | 8 | 3 |
| test | 고정 후 한 번만 평가 | 8 | 8 | 8 | 4 |
| rel_test | 고정 후 한 번만 평가 | 5 | 5 | 5 | 2 |

네 세트 모두에서 침묵해야 할 건을 알린 경우와 알려야 할 건을 침묵한 경우는 없었습니다.

이 수치를 읽을 때 알아 둘 점

- 이벤트와 정답, 테스트 세트까지 모두 만든 사람이 같습니다. 테스트 세트도 개발 세트와 비슷한 유형이라, 처음 보는 유형에 대한 근거는 아닙니다.
- 모델이 직접 판단한 건은 37건 중 18건이고 나머지는 규칙에서 끝납니다. 세트마다 한 번 돌린 결과입니다.
- 12월 15일에 차단된 시도의 기본 처리를 알림에서 침묵으로 바꾸면서 정답 7건을 고쳤습니다. 테스트 세트의 3건(T05, Q01, Q03)이 여기에 포함되며, 고친 시점은 테스트 세트를 실제 모델로 돌리기 전입니다.
- 모든 건이 맞았다는 것은 평가가 쉽다는 뜻이기도 합니다. 판단이 갈리는 이벤트를 더 넣는 것이 다음 과제입니다.

## 실행

    git clone https://github.com/jintaehyeon97/soc-agent.git
    cd soc-agent
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt

API 키 없이 돌려 보기

    python run.py demo                  # 장면 16개 재생, 결과물은 outputs/
    python run.py eval --set dev        # 정답과 비교 (dev, rel, test, rel_test)
    python run.py personalize           # 설정을 바꾸면 행동이 달라지는지
    python smoke_agent.py               # 가짜 모델로 도구 호출, 승인 대기, 재개 확인

키 없는 모드는 단순 규칙 판단기로 흐름만 재현합니다. 위 평가 결과는 아래처럼 실제 모델로 잰 값입니다.

    pip install langchain-google-genai
    set GOOGLE_API_KEY=키
    set SOC_MODEL=google_genai:gemini-3.5-flash-lite
    python run.py eval --set dev --judge agent

모델은 `SOC_MODEL` 하나로 바꿉니다. 실제 관제 로그를 다룬다면 외부 API 대신 내부에서 돌리는 모델로 바꿔야 합니다.

## 기준값과 출처

기준값은 `data/seed/profile.json`에 있고 요원이 바꿀 수 있습니다. 공개 자료도 환경에 맞춰 조정하라고 권합니다.

| 기준 | 기본값 | 근거 |
|---|---|---|
| 차단된 시도는 기록만 | 알리지 않음 | 관제 센터 알림을 분석한 연구에서 실제 침해로 이어지지 않은 공격 시도가 27%, 업무상 이유가 있는 정상 트리거가 49%였다 [1] |
| 같은 건 반복을 중복으로 보는 시간 | 60분 | 탐지 범위나 알림 억제 시간을 1시간으로 둔 제품 문서 예 [2][3] |
| 같은 자산을 노린 출발지를 묶는 시간 | 30분 | 공개 탐지 규칙의 집계 시간이 20분에서 1시간 사이 [4] |
| 분산 시도로 보는 출발지 수 | 3곳 | 공개 규칙은 5 이상이 많다. 작은 가상 환경에 맞춰 낮게 잡은 값이다 |
| 같은 출발지의 다른 탐지를 잇는 시간 | 120분 | 출처 없음. 임의로 정한 값 |
| 횟수 증가를 변화로 보는 배수 | 5배 | 출처 없음. 임의로 정한 값 |

1. Yang 외, "True Attacks, Attack Attempts, or Benign Triggers? An Empirical Measurement of Network Alerts in a Security Operations Center", USENIX Security 2024
2. Splunk Enterprise Security correlation search tutorial (Excessive Failed Logins, Last 60 minutes)
3. Google Security Operations, Configure alert suppression (throttling)
4. Azure-Sentinel, SigninPasswordSpray.yaml (기본 20분, 계정 5개)

## 한계

- 데이터는 전부 가상입니다. 실제 관제 환경의 양과 다양성에서는 검증하지 않았습니다.
- 모델이 끝내는 도구를 부르지 않고 끝나는 경우가 있어 두 번까지 다시 요청합니다. 그래도 기록되지 않으면 알림으로 처리하고 대화를 `debug/`에 남깁니다.
- 메일 본문의 승인 주장은 정규식으로 잡습니다. 새로운 표현은 놓칠 수 있습니다.
- 자산은 요청 주소의 앞부분으로만 구분합니다.
- LangSmith를 켜면 로그 내용이 외부 서버로 전송됩니다. 가상 데이터라서 켰습니다.

## 폴더

    soc/            규칙 관문, 관계, 도구, 프롬프트, 처리 흐름
    data/seed/      요원 프로필, 차단 목록, 오탐 이력의 초기 상태
    data/events/    가상 이벤트와 정답 (dev, rel, test, rel_test)
    data/ontology.json   출발지, 자산, 공격 단계의 관계
    run.py          재생, 평가, 개인화 확인
    make_data.py    가상 데이터 생성
