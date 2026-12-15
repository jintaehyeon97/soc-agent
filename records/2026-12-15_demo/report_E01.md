# [누리통신] SQL_INJECTION 차단 요청 (203.0.113.21)

## 사실 (시스템이 이벤트에서 채움)

| 항목 | 값 |
|---|---|
| 시각 | 2026-12-14 09:12 |
| 고객사 | 누리통신 |
| 탐지 장비와 룰 | WAF · SQL_INJECTION |
| 출발지 | 203.0.113.21 |
| 대상 | /board/view?id=1 UNION SELECT user,pw FROM member-- (게시판, 중요도 low) |
| 탐지 건수 | 16건 |
| 응답 코드별 건수 | 200 14건, 403 2건 |

근거 로그 (원본 그대로)

    203.0.113.21 "GET /board/view?id=1 UNION SELECT user,pw FROM member--" 200 "sqlmap/1.8"
    203.0.113.21 "GET /board/view?id=1 AND 1=1--" 200 "sqlmap/1.8"

## 분석 (에이전트 작성, 요원 확인 필요)

제목 제안: [누리통신] SQL Injection 공격 시도 차단 요청 (203.0.113.21)

개요:
2026-12-14 09:12 경, 고객사 누리통신 WAF 장비에 203.0.113.21 출발지로부터 SQL Injection 공격 시도가 탐지되었습니다.

근거 로그:
1: 203.0.113.21 "GET /board/view?id=1 UNION SELECT user,pw FROM member--" 200 "sqlmap/1.8"
2: 203.0.113.21 "GET /board/view?id=1 AND 1=1--" 200 "sqlmap/1.8"

판단:
sqlmap 도구를 이용해 UNION SELECT 구문 등을 포함한 SQL Injection 공격 시도가 확인되었으며, 해당 요청들에 대해 200(성공) 응답이 반환되어 공격이 통했을 가능성이 있습니다.

권고:
- 차단 대상 IP: 203.0.113.21
- 고객사 확인 사항: 게시판 조회 기능(` /board/view`)을 대상으로 한 SQL Injection 공격 성공 여부 및 데이터 유출 가능성 점검 필요
