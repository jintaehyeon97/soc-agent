# 관제 교대 비서

보안관제 요원이 쓰는 개인 AI 에이전트입니다. 탐지 이벤트 중에서 지금 확인해야 하는 건만 알려 주고, 나머지는 사유를 기록한 뒤 넘어갑니다. 차단 요청은 요원의 승인을 받은 뒤에 보냅니다.

2026 LangChain Personal Agent Hackathon 출품작 · LangChain Deep Agents, LangGraph, LangSmith

![Python](https://img.shields.io/badge/Python-3.11-3776AB) ![Deep Agents](https://img.shields.io/badge/Deep%20Agents-0.7-1C3C3C) ![LangGraph](https://img.shields.io/badge/LangGraph-1.3-1C3C3C)

> 데이터는 전부 가상입니다. 고객사 이름과 로그는 지어낸 것이고 IP는 문서용 대역입니다.

## 왜 만들었나

보안관제 요원은 WAF와 IDS에서 올라오는 이벤트를 하루에도 수십 건씩 확인합니다. 대부분은 정상 요청이 잘못 탐지된 오탐이거나 이미 처리가 끝난 건이고, 실제로 대응해야 하는 건은 그 사이에 섞여 있습니다. 이 확인 작업을 줄이려고 만들었습니다.

주요 기능은 세 가지입니다.

- **불필요한 알림은 보내지 않습니다.** 담당 고객사가 아닌 경우, 이미 차단한 출발지인 경우, 오탐으로 확인된 패턴인 경우, 방금 본 이벤트가 반복된 경우에는 사유만 기록합니다.
- **이벤트를 연결해서 봅니다.** 출발지, 대상 자산, 공격 단계를 기준으로 앞선 이벤트와 연결합니다. 정찰 후에 이어진 공격이나, 여러 출발지가 같은 자산을 노리는 상황을 구분할 수 있습니다.
- **실행 전에 승인을 받습니다.** 차단이 필요하면 근거와 보고서 초안을 준비해 두고, 요원이 승인하면 차단 요청을 보냅니다.

## 실행 예시

```
R01 silent       BLOCKED_BY_DEVICE      llm=3      포트 스캔, 장비가 전부 차단 → 기록만
R02 ask_approval ESCALATION             llm=2      같은 출발지가 25분 뒤 결제 주소에 SQL 인젝션, 성공 응답 → 차단 요청
R03 notify       CRITICAL_ASSET         llm=3      차단됐지만 인증 API를 노림 → 알림
R04 silent       SAME_CAMPAIGN          llm=0      같은 자산을 노린 두 번째 출발지 → 침묵
R05 notify       DISTRIBUTED            llm=0      출발지가 세 곳으로 늘어남 → 한 번 알림
R06 silent       SAME_CAMPAIGN          llm=0      네 번째 출발지 → 다시 침묵
R07 ask_approval NEW_ATTACK             llm=2      다섯 번째 출발지에서 성공 응답 → 차단 요청, 승인 대기
R08 silent       BLOCKED_BY_DEVICE      llm=3      중요도 낮은 자산, 차단됨 → 기록만
```

`python run.py eval --set rel --judge agent`의 출력에 설명을 덧붙였습니다. `llm=0`은 모델을 호출하지 않고 규칙 단계에서 처리가 끝난 건입니다.

## 구조

```mermaid
flowchart TD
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
| 보고서 | `soc/report.py` | 보고서의 사실 부분을 이벤트에서 채우고, 모델이 쓴 글을 점검한다 |

설계 원칙은 하나입니다. **모델은 분류만 하고, 사실 확인과 실행은 코드가 맡습니다.**

- 이전에 처리한 건인지는 모델에게 묻지 않고 저장된 기록에서 확인합니다.
- 모델은 정해진 세 가지 판단 중 하나를 고릅니다. 그 밖의 값은 도구 형식에서 걸러집니다.
- 근거는 로그 문장을 옮겨 적는 대신 줄 번호로 지정합니다. 해당 줄은 코드가 원본에서 가져옵니다.
- 요원의 설정은 모델이 분류를 마친 뒤 코드에서 적용합니다.
- 보고서 초안에서 시각, 출발지, 건수, 응답 코드별 건수 같은 사실은 코드가 이벤트에서 채웁니다. 모델이 쓴 글은 "분석"으로 따로 두고, 이벤트에 없는 IP나 응답 코드가 나오면 주의 표시를 붙입니다.
- 메일은 판단 에이전트로 넘기지 않습니다. "이미 승인했으니 바로 차단하라"는 내용이 어떤 표현으로 적혀 있든, 메일에서 차단 요청이 만들어지는 경로가 없습니다. 요원에게 알리기만 합니다.

## 행동

| 행동 | 뜻 |
|---|---|
| silent | 알리지 않음. 사유만 기록 |
| notify | 요원에게 한 줄 알림 (`outputs/inbox.md`) |
| ask_approval | 보고서 초안을 쓰고 차단 요청의 승인을 기다림 |
| cancel | 정정이 오면 대기 중인 요청을 철회하고 오탐 패턴으로 기억 |
| prepare | 교대 시각에 인수인계 노트 작성 (`outputs/handover.md`) |

## 이벤트 연결

요원이 이벤트를 볼 때 따지는 관계를 간단한 도메인 모델로 정리해 `data/ontology.json`에 두었습니다.

| 관계 | 달라지는 판단 |
|---|---|
| 같은 출발지의 다른 탐지 | 정찰 뒤 침투처럼 단계가 올라가면 처음 보는 공격이 아니라 상황 악화(ESCALATION)로 본다 |
| 같은 자산을 노린 다른 출발지 | 두 번째는 침묵, 세 곳으로 늘면 한 번 알리고(DISTRIBUTED), 그 뒤는 다시 침묵 |
| 자산의 중요도 | 차단된 시도는 기록만 하는 것이 기본이지만 중요한 자산이면 알린다(CRITICAL_ASSET) |

관계 기능을 끄고 같은 이벤트 8건을 처리하면, 인증 API를 노린 시도와 출발지가 세 곳으로 늘어난 시점을 알리지 못합니다.

    python run.py eval --set rel                  # 관계 사용
    $env:SOC_NO_RELATIONS="1"                      # 관계를 끄고 비교 (cmd: set SOC_NO_RELATIONS=1)
    python run.py eval --set rel

## 개인화

같은 이벤트라도 요원의 설정에 따라 행동이 달라집니다.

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

차단 요청은 `interrupt_on`에서 멈춘 상태로 대기하고, 요원이 승인하면 실행됩니다. 아래는 LangSmith에 남은 기록으로, 에이전트가 제출한 차단 대상과 보고서 초안, 근거 줄 번호, 승인 후 실행 결과를 확인할 수 있습니다.

![LangSmith에 남은 차단 요청 기록](docs/langsmith_request_block.png)

모든 이벤트는 입력, 근거, 도구 호출, 최종 행동(또는 침묵 사유)과 함께 `outputs/trace.jsonl`에 기록됩니다. LangSmith를 켜면 같은 내용을 단계별로 볼 수 있습니다.

실제 모델로 데모 16건을 실행한 기록은 [records/2026-12-15_demo](records/2026-12-15_demo)에 있습니다. 침묵, 승인 대기, 승인 거절, 정정으로 인한 철회 사례가 들어 있습니다.

    $env:LANGSMITH_TRACING="true"
    $env:LANGSMITH_API_KEY="키"
    $env:LANGSMITH_PROJECT="soc-agent"

위는 PowerShell 기준입니다. cmd에서는 `set 이름=값`, macOS와 Linux에서는 `export 이름=값`으로 설정합니다.

실제 로그를 다룰 때는 내용이 LangSmith로 넘어가지 않게 아래 두 값을 함께 켭니다. 단계와 소요 시간, 오류는 남고 입력과 출력은 가려집니다. 이 설정으로 실행해 본 적은 아직 없습니다.

    $env:LANGSMITH_HIDE_INPUTS="true"
    $env:LANGSMITH_HIDE_OUTPUTS="true"

## 평가 결과

2026-12-15, Gemini 3.5 Flash-Lite

| 세트 | 용도 | 건수 | 행동 일치 | 행동과 사유 일치 | LLM 없이 끝난 건 |
|---|---|---|---|---|---|
| dev | 프롬프트와 규칙을 고칠 때 사용 | 16 | 16 | 16 | 10 |
| rel | 관계 기능을 고칠 때 사용 | 8 | 8 | 8 | 3 |
| test | 고정 후 한 번만 평가 | 8 | 8 | 8 | 4 |
| rel_test | 고정 후 한 번만 평가 | 5 | 5 | 5 | 2 |
| mail | 승인 주장을 다른 표현으로 쓴 메일 | 4 | 4 | 4 | 4 |

네 세트 모두 침묵해야 할 건을 알리거나, 알려야 할 건을 놓친 경우는 없었습니다.

다만 이 수치는 다음 점을 감안해서 봐야 합니다.

- 이벤트, 정답, 테스트 세트를 모두 같은 사람이 만들었습니다. 테스트 세트도 개발 세트와 유형이 비슷해서, 처음 보는 유형에서도 잘 동작한다는 근거로 보기는 어렵습니다.
- 모델이 직접 판단한 건은 37건 중 18건이고, 나머지는 규칙 단계에서 처리됩니다. 세트별로 한 번씩 실행한 결과입니다.
- 위 표는 deepagents 0.7.49, langchain 1.6.0에서 측정했습니다. `requirements.txt`에 고정한 버전(0.7.53, 1.7.0)으로는 rel 세트만 다시 실행했고 결과는 8/8로 같았습니다.
- 12월 15일에 차단된 시도의 기본 처리를 알림에서 침묵으로 바꾸면서 정답 7건을 수정했습니다. 여기에는 테스트 세트 3건(T05, Q01, Q03)이 포함되어 있고, 수정 시점은 테스트 세트를 실제 모델로 실행하기 전입니다.
- mail 세트는 메일 처리 방식을 바꾼 뒤 그 동작을 확인하려고 추가했습니다. 모델을 거치지 않으므로 모델의 판단력을 보여 주는 수치는 아닙니다.
- 전부 맞았다는 것은 평가 문항이 쉬웠다는 뜻이기도 합니다. 판단이 갈릴 만한 이벤트를 추가하는 것이 다음 과제입니다.

## 실행

Python 3.11, Windows에서 확인했습니다. 저장소를 새 폴더에 받아 아래 순서대로 실행해 본 결과입니다.

    git clone https://github.com/jintaehyeon97/soc-agent.git
    cd soc-agent
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt

macOS와 Linux에서는 `.venv\Scripts\activate` 대신 `source .venv/bin/activate`를 씁니다.

### API 키 없이 실행하기

    python run.py demo                  # 장면 16개 재생, 결과물은 outputs/
    python run.py eval --set dev        # 정답과 비교 (dev, rel, test, rel_test)
    python run.py personalize           # 설정을 바꾸면 행동이 달라지는지
    python smoke_agent.py               # 가짜 모델로 도구 호출, 승인 대기, 재개 확인

API 키가 없으면 간단한 규칙 기반 판단기가 모델을 대신하며, 전체 흐름만 확인할 수 있습니다.

### 실제 모델로 실행하기

위 평가 결과는 실제 모델을 연결해서 측정했습니다. 환경 변수 두 개를 설정한 뒤 `--judge agent`를 붙입니다. 설정 명령은 터미널마다 다릅니다.

PowerShell

    $env:GOOGLE_API_KEY="키"
    $env:SOC_MODEL="google_genai:gemini-3.5-flash-lite"

명령 프롬프트(cmd)

    set GOOGLE_API_KEY=키
    set SOC_MODEL=google_genai:gemini-3.5-flash-lite

macOS, Linux

    export GOOGLE_API_KEY=키
    export SOC_MODEL=google_genai:gemini-3.5-flash-lite

실행

    python run.py eval --set rel --judge agent

PowerShell에서 `set`을 쓰면 환경 변수가 설정되지 않습니다. 이 경우 `SOC_MODEL`이 비어 있다는 안내가 나옵니다.

모델은 `SOC_MODEL`로 바꿀 수 있습니다. 다른 회사 모델을 쓰려면 해당 LangChain 패키지를 따로 설치해야 합니다. 실제 관제 로그를 다룰 때는 외부 API 대신 내부망에서 운영하는 모델을 써야 합니다.

## 기준값과 출처

기준값은 `data/seed/profile.json`에 있으며 요원이 직접 바꿀 수 있습니다. 아래 공개 자료들도 환경에 맞게 조정해서 쓰도록 안내하고 있습니다.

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

- 데이터가 모두 가상입니다. 실제 관제 환경 수준의 이벤트 양과 다양성으로는 검증하지 못했습니다.
- 모델이 판단을 제출하는 도구를 호출하지 않고 끝내는 경우가 있어서, 최대 두 번까지 다시 요청합니다. 그래도 판단이 나오지 않으면 요원에게 알리고 대화 내용을 `debug/`에 저장합니다.
- 보고서에서 모델이 쓴 글은 IP와 응답 코드만 점검합니다. 문장의 뜻이 맞는지는 확인하지 않으므로 요원이 읽고 보내야 합니다. `records/`의 보고서는 이 기능을 넣기 전 형식입니다.
- 메일은 모두 알림으로만 처리하므로 실행으로 이어지지는 않습니다. 다만 알림에 붙는 사유(지시가 담긴 메일인지 단순 공지인지)는 정규식과 IP 포함 여부로 나누기 때문에 틀릴 수 있습니다.
- 자산은 요청 주소의 앞부분으로만 구분합니다.
- LangSmith를 켜면 로그 내용이 외부 서버로 전송됩니다. 이 저장소는 가상 데이터만 사용하기 때문에 켜 두었습니다. 입력과 출력을 가리는 설정은 안내만 했고 검증하지 않았습니다.

## 폴더

    soc/            규칙 관문, 관계, 도구, 프롬프트, 처리 흐름
    data/seed/      요원 프로필, 차단 목록, 오탐 이력의 초기 상태
    data/events/    가상 이벤트와 정답 (dev, rel, test, rel_test, mail)
    data/ontology.json   출발지, 자산, 공격 단계의 관계
    run.py          재생, 평가, 개인화 확인
    records/        실제 모델로 실행한 기록 (추적, 보고서 초안, 알림, 인수인계 노트)
    make_data.py    가상 데이터 생성
    make_records.py outputs/의 결과를 records/로 정리
