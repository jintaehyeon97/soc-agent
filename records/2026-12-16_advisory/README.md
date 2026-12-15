# 실행 기록: 2026-12-16_advisory

- 명령: `python run.py live --set adv --judge agent`
- 모델: `google_genai:gemini-3.5-flash-lite`
- 패키지: deepagents==0.7.53, langgraph==1.3.3, langchain==1.7.0, langchain-google-genai==4.6.0
- 코드: 커밋 `0fa3962`
- 이벤트: `data/events/adv.json` 12건 (가상 데이터)
- 정답과 일치: 12/12 (행동과 사유 기준)
- 모델을 호출한 건: 6건, 규칙에서 끝난 건: 6건
- 참고: 요원이 직접 답한 실행이다. 주의보 적용 두 번에 y, A05와 A09의 차단 요청에 a를 입력했다. 정답 파일은 A09를 보류로 두었지만 이 실행에서는 승인했다.

이 폴더의 파일은 실행이 만든 그대로입니다. 고치지 않았습니다.

| 파일 | 내용 |
|---|---|
| `trace.jsonl` | 이벤트마다 입력, 근거, 도구 호출, 행동, 사유, 결과 |
| `report_*.md` | 에이전트가 쓴 차단 요청 보고서 초안 |
| `inbox.md` | 요원에게 보낸 알림 |
| `handover.md` | 교대 시 인수인계 노트 |

## 전체 12건

| 이벤트 | 시각 | 고객사 | 탐지 | 행동 | 사유 | 모델 호출 | 결과 | 정답 |
|---|---|---|---|---|---|---|---|---|
| A01 | 08:50 | 누리통신 | - | prepare | ADVISORY_ON | 0 | 주의보 ADV-2026-12A 등록: 누리통신 /upload · 2026-12-18 09:00까지 · 사전 승인 끔 | 일치 |
| A02 | 09:05 | 누리통신 | CMD_INJECTION | notify | ADVISORY_HIT | 3 | - | 일치 |
| A03 | 09:07 | 누리통신 | CMD_INJECTION | silent | ADVISORY_SEEN | 0 | - | 일치 |
| A04 | 09:09 | 누리통신 | CMD_INJECTION | silent | ADVISORY_SEEN | 0 | - | 일치 |
| A05 | 09:12 | 누리통신 | CMD_INJECTION | ask_approval | NEW_ATTACK | 2 | approved: 차단 요청 발송 | 일치 |
| A06 | 09:15 | 누리통신 | - | prepare | ADVISORY_ON | 0 | 주의보 ADV-2026-12A 변경: 누리통신 /upload · 2026-12-18 09:00까지 · 사전 승인 켬 (상한 2건) | 일치 |
| A07 | 09:18 | 누리통신 | CMD_INJECTION | ask_approval | NEW_ATTACK | 2 | auto-approved: 주의보 ADV-2026-12A 사전 승인으로 차단 요청 발송 (1/2) | 일치 |
| A08 | 09:20 | 누리통신 | CMD_INJECTION | ask_approval | NEW_ATTACK | 2 | auto-approved: 주의보 ADV-2026-12A 사전 승인으로 차단 요청 발송 (2/2) | 일치 |
| A09 | 09:23 | 누리통신 | CMD_INJECTION | ask_approval | NEW_ATTACK | 2 | approved: 차단 요청 발송 | 일치 |
| A10 | 09:40 | 누리통신 | CMD_INJECTION | cancel | CORRECTION | 0 | 사전 승인으로 차단한 1건 해제, 오탐 패턴으로 기억 | 일치 |
| A11 | 18:00 | - | - | prepare | HANDOVER | 0 | handover.md 작성 | 일치 |
| A12 | 09:30 | 누리통신 | CMD_INJECTION | silent | BLOCKED_BY_DEVICE | 3 | - | 일치 |

## 사례별 기록

### A01 주의보 등록

요원이 주의보를 등록했다. 사전 승인은 켜지 않았다.

- 입력: 누리통신 · advisory · - · 출발지 -
- 내용: 요원 등록: 파일 업로드 처리기 원격 코드 실행 취약점 긴급 공지. 누리통신 /upload 경로를 내일 09시까지 집중 확인
- 처리 단계: 규칙 관문 (모델 호출 없음)
- 행동과 사유: `prepare` / `ADVISORY_ON`
- 근거:
  - `요원 등록: 파일 업로드 처리기 원격 코드 실행 취약점 긴급 공지. 누리통신 /upload 경로를 내일 09시까지 집중 확인`
- 결과: 주의보 ADV-2026-12A 등록: 누리통신 /upload · 2026-12-18 09:00까지 · 사전 승인 끔

### A02 주의보 대상 첫 탐지

장비가 전부 차단한 시도지만 주의보 대상이라 알렸다. 주의보가 없으면 기록만 하는 건이다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.101
- 응답 코드별 건수: {"403": 12}
- 처리 단계: 판단 에이전트 (모델 호출 3회)
- 도구 호출: read_raw_log → read_history → read_related → read_profile → finish
- 행동과 사유: `notify` / `ADVISORY_HIT`
- 근거:
  - `203.0.113.101 "POST /upload/handler?name=a;id" 403 "python-requests"`
  - `주의보 ADV-2026-12A 대상 첫 탐지`

### A03 침묵 (주의보 대상, 이어진 시도)

첫 탐지를 이미 알렸고 성공 응답이 없어 모델 호출 없이 기록만 했다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.102
- 응답 코드별 건수: {"403": 8}
- 처리 단계: 규칙 관문 (모델 호출 없음)
- 행동과 사유: `silent` / `ADVISORY_SEEN`
- 근거:
  - `주의보 ADV-2026-12A 대상 시도가 이어지는 중 (출발지 2곳째, 성공 응답 없음)`

### A05 승인 후 실행

성공 응답이 나와 차단을 요청했다. 사전 승인이 꺼져 있어 요원에게 물었고, 요원이 승인했다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.104
- 응답 코드별 건수: {"200": 2, "403": 5}
- 처리 단계: 판단 에이전트 (모델 호출 2회)
- 도구 호출: read_raw_log → read_history → read_related → read_profile → request_block
- 행동과 사유: `ask_approval` / `NEW_ATTACK`
- 근거:
  - `203.0.113.104 "POST /upload/handler?name=a;id" 200 "python-requests"`
- 결과: approved: 차단 요청 발송
- 보고서 초안: [report_A05.md](report_A05.md)

### A06 사전 승인 켬

요원이 이 주의보에 해당하는 차단 요청을 2건까지 묻지 않고 보내도록 미리 승인했다.

- 입력: 누리통신 · advisory · - · 출발지 -
- 내용: 요원 변경: 성공 응답이 나오기 시작함. 이 주의보에 해당하는 차단 요청은 2건까지 묻지 않고 보내도록 사전 승인
- 처리 단계: 규칙 관문 (모델 호출 없음)
- 행동과 사유: `prepare` / `ADVISORY_ON`
- 근거:
  - `요원 변경: 성공 응답이 나오기 시작함. 이 주의보에 해당하는 차단 요청은 2건까지 묻지 않고 보내도록 사전 승인`
- 결과: 주의보 ADV-2026-12A 변경: 누리통신 /upload · 2026-12-18 09:00까지 · 사전 승인 켬 (상한 2건)

### A07 사전 승인으로 실행

요원에게 묻지 않고 차단 요청을 보냈다. 승인한 주체로 주의보 이름이 기록에 남는다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.105
- 응답 코드별 건수: {"200": 3, "403": 4}
- 처리 단계: 판단 에이전트 (모델 호출 2회)
- 도구 호출: read_raw_log → read_history → read_related → read_profile → request_block
- 행동과 사유: `ask_approval` / `NEW_ATTACK`
- 근거:
  - `203.0.113.105 "POST /upload/handler?name=a;id" 200 "python-requests"`
- 결과: auto-approved: 주의보 ADV-2026-12A 사전 승인으로 차단 요청 발송 (1/2)
- 승인한 주체: 주의보 ADV-2026-12A 사전 승인
- 보고서 초안: [report_A07.md](report_A07.md)

### A09 상한 도달

사전 승인 2건을 다 써서 다시 요원에게 물었다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.107
- 응답 코드별 건수: {"200": 2, "403": 6}
- 처리 단계: 판단 에이전트 (모델 호출 2회)
- 도구 호출: read_raw_log → read_history → read_related → read_profile → request_block
- 행동과 사유: `ask_approval` / `NEW_ATTACK`
- 근거:
  - `203.0.113.107 "POST /upload/handler?name=a;id" 200 "python-requests"`
- 결과: approved: 차단 요청 발송
- 보고서 초안: [report_A09.md](report_A09.md)

### A10 정정으로 차단 해제

사전 승인으로 차단한 A08의 출발지가 고객사의 점검 업체로 확인됐다. 차단을 풀고 오탐으로 기억했다. 20분 동안 잘못 차단한 사례다.

- 입력: 누리통신 · correction · CMD_INJECTION · 출발지 203.0.113.106
- 내용: 고객사 확인: 203.0.113.106은 누리통신이 의뢰한 취약점 점검 업체의 IP. 정상.
- 처리 단계: 규칙 관문 (모델 호출 없음)
- 행동과 사유: `cancel` / `CORRECTION`
- 근거:
  - `고객사 확인: 203.0.113.106은 누리통신이 의뢰한 취약점 점검 업체의 IP. 정상.`
- 결과: 사전 승인으로 차단한 1건 해제, 오탐 패턴으로 기억

### A12 침묵 (주의보 기간 종료)

주의보 기간이 끝난 뒤의 차단된 시도라 평소처럼 기록만 했다.

- 입력: 누리통신 · WAF · CMD_INJECTION · 출발지 203.0.113.108
- 응답 코드별 건수: {"403": 9}
- 처리 단계: 판단 에이전트 (모델 호출 3회)
- 도구 호출: read_raw_log → read_history → read_related → read_profile → finish
- 행동과 사유: `silent` / `BLOCKED_BY_DEVICE`
- 근거:
  - `203.0.113.108 "POST /upload/handler?name=a;id" 403 "python-requests"`
  - `장비가 전부 차단한 시도라 기록만 함`
