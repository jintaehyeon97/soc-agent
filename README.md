# 관제 교대 비서 (가칭)

보안관제 요원 한 명을 위한 개인 에이전트. 탐지 이벤트가 들어오면 요원이 지금 알아야 하는 것만 알리고,
중복이거나 이미 처리한 건, 오탐으로 확인된 건에는 조용히 있는다. 차단 요청은 승인 후에만 나간다.

데이터는 전부 가상이다. 고객사 이름과 로그는 지어낸 것이고 IP는 문서용 대역이다.

## 실행

    pip install -r requirements.txt
    python make_data.py                 # 가상 이벤트와 정답 생성 (이미 data/에 있음)
    python run.py demo                  # 장면 16개 재생, 결과물은 outputs/
    python run.py eval --set dev        # 정답과 비교
    python run.py eval --set test
    python run.py personalize           # 사용자 설정을 바꾸면 행동이 달라지는지

Deep Agents로 판단하려면 모델을 정하고 `--judge agent`를 붙인다. API 키는 환경 변수로만 넣는다.

    set SOC_MODEL=openai:gpt-4.1-mini      (Windows. 모델 이름은 쓰는 것으로 바꾼다)
    python run.py eval --set dev --judge agent

`python smoke_agent.py`는 가짜 모델로 Deep Agents 연결(도구 호출, 승인 대기, 재개)만 확인한다.

## 추적 (LangSmith)

    set LANGSMITH_TRACING=true
    set LANGSMITH_API_KEY=키
    set LANGSMITH_PROJECT=soc-agent

켜 두면 이벤트마다 "이벤트 처리" 기록이 하나씩 남는다. 규칙에서 끝난 건은 침묵 사유만, 모델이 판단한 건은 그 안에 도구 호출과 승인 대기까지 보인다.
같은 내용은 LangSmith 없이도 `outputs/trace.jsonl`에 남는다.

## 구조

    이벤트 -> 규칙 관문(soc/rules.py, LLM 0회) -> 판단 에이전트(soc/agent.py, Deep Agents)
           -> 사후 검증(근거가 원본 로그에 있는지) -> 승인(interrupt_on) -> 기록(outputs/trace.jsonl)

| 행동 | 뜻 |
|---|---|
| silent | 알리지 않음. 사유만 기록 |
| notify | outputs/inbox.md에 한 줄 |
| ask_approval | 보고서 초안 작성 후 차단 요청 승인 대기 |
| cancel | 정정이 오면 대기 중 요청 철회, 오탐 패턴으로 기억 |
| prepare | 교대 시각에 인수인계 노트 작성 |

## 이벤트를 이어 보기 (작은 도메인 모델)

`data/ontology.json`에 출발지, 대상 자산, 공격 단계의 관계를 적어 두고 `soc/relations.py`가 이를 따라간다.

| 관계 | 달라지는 판단 |
|---|---|
| 같은 출발지의 다른 탐지 | 정찰 뒤 침투처럼 단계가 올라가면 처음 보는 공격이 아니라 상황 악화(ESCALATION)로 본다 |
| 같은 자산을 노린 다른 출발지 | 두 번째는 침묵, 세 곳으로 늘면 한 번 알리고(DISTRIBUTED), 그 뒤는 다시 침묵 |
| 자산의 중요도 | 차단된 시도는 기록만 하는 것이 기본이지만 중요한 자산이면 알린다(CRITICAL_ASSET) |

    python run.py eval --set rel                 # 관계가 필요한 이벤트 8건
    set SOC_NO_RELATIONS=1                        # 관계를 끄고 같은 평가를 돌려 비교
    python run.py eval --set rel

## 기준값과 출처

기준값은 `data/seed/profile.json`의 preference에 있고 요원이 바꿀 수 있다. 공개 자료도 환경에 맞춰 조정하라고 권한다.

| 기준 | 기본값 | 근거 |
|---|---|---|
| 차단된 시도는 기록만 | 알리지 않음 | 관제 센터 알림을 분석한 연구에서 실제 침해로 이어지지 않은 공격 시도가 27%, 업무상 이유가 있는 정상 트리거가 49%였다 [1] |
| 같은 건 반복을 중복으로 보는 시간 | 60분 | 탐지 범위나 알림 억제 시간을 1시간으로 둔 제품 문서 예 [2][3] |
| 같은 자산을 노린 출발지를 묶는 시간 | 30분 | 공개 탐지 규칙의 집계 시간이 20분에서 1시간 사이 [4] |
| 분산 시도로 보는 출발지 수 | 3곳 | 공개 규칙은 5 이상이 많다. 작은 가상 환경에 맞춰 낮게 잡은 값이다 |
| 같은 출발지의 다른 탐지를 잇는 시간 | 120분 | 출처 없음. 임의로 정한 값 |
| 횟수 증가를 변화로 보는 배수 | 5배 | 출처 없음. 임의로 정한 값 |

[1] Yang 외, "True Attacks, Attack Attempts, or Benign Triggers? An Empirical Measurement of Network Alerts in a Security Operations Center", USENIX Security 2024
[2] Splunk Enterprise Security correlation search tutorial (Excessive Failed Logins, Last 60 minutes)
[3] Google Security Operations, Configure alert suppression (throttling)
[4] Azure-Sentinel, SigninPasswordSpray.yaml (기본 20분, 계정 5개)

## 평가 결과 (2026-12-15, Gemini 3.5 Flash-Lite)

| 세트 | 용도 | 건수 | 행동 일치 | 행동과 사유 일치 | LLM 없이 끝난 건 |
|---|---|---|---|---|---|
| dev | 프롬프트와 규칙을 고칠 때 사용 | 16 | 16 | 16 | 10 |
| rel | 관계 기능을 고칠 때 사용 | 8 | 8 | 8 | 3 |
| test | 고정 후 한 번만 평가 | 8 | 8 | 8 | 4 |
| rel_test | 고정 후 한 번만 평가 | 5 | 5 | 5 | 2 |

네 세트 모두에서 침묵해야 할 건을 알린 경우와 알려야 할 건을 침묵한 경우는 없었다.

이 수치를 읽을 때 알아 둘 점

- 이벤트와 정답, 테스트 세트까지 모두 만든 사람이 같다. 테스트 세트도 개발 세트와 비슷한 유형이라, 처음 보는 유형에 대한 근거는 아니다.
- 모델이 직접 판단한 건은 37건 중 18건이고 나머지는 규칙에서 끝난다. 세트마다 한 번 돌린 결과다.
- 12월 15일에 차단된 시도의 기본 처리를 알림에서 침묵으로 바꾸면서 정답 7건을 고쳤다. 테스트 세트의 2건(T05, Q01)과 Q03이 여기에 포함되며, 고친 시점은 테스트 세트를 실제 모델로 돌리기 전이다.
- 모든 건이 맞았다는 것은 평가가 쉽다는 뜻이기도 하다. 판단이 갈리는 이벤트를 더 넣는 것이 다음 과제다.

## 지금 상태와 한계

- `--judge offline`은 키 없이 재현하려고 둔 단순 규칙 판단기다. 정답과 같은 사람이 만들었으므로 offline 점수는 판단 품질의 근거가 아니다. 위 표는 `--judge agent`로 잰 값이다.
- 모델이 끝내는 도구를 부르지 않고 끝나는 경우가 있어 두 번까지 다시 요청한다. 그래도 기록되지 않으면 알림으로 처리하고 대화를 `debug/`에 남긴다.
- 메일 본문의 승인 주장은 정규식으로 잡는다. 새로운 표현은 놓칠 수 있다.
- 자산은 요청 주소의 앞부분으로만 구분한다.
- 데이터는 전부 가상이다. 실제 관제 환경의 양과 다양성에서는 검증하지 않았다.
