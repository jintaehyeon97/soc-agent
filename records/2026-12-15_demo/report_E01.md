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

제목 제안: [누리통신] SQL Injection 공격 시도 및 성공(응답 200) 차단 요청

개요: 2026-12-14 09:12 누리통신 WAF 장비에서 출발지 IP 203.0.113.21가 sqlmap 도구를 이용해 게시판(/board/view) 대상 SQL Injection 공격을 시도한 건이 탐지됨.

근거 로그:
1: 203.0.113.21 "GET /board/view?id=1 UNION SELECT user,pw FROM member--" 200 "sqlmap/1.8"
2: 203.0.113.21 "GET /board/view?id=1 AND 1=1--" 200 "sqlmap/1.8"

판단: 
- `UNION SELECT`, `AND 1=1` 등의 SQL Injection 공격 구문이 포함된 요청에 대해 응답 코드가 200(성공)으로 반환되어 공격이 통했을 가능성이 있음.
- `sqlmap` 유저에이전트를 사용한 명백한 자동화 공격 시도임.

권고:
- 차단 대상 IP: 203.0.113.21
- 고객사(누리통신)는 해당 IP의 접근을 차단하고, DB 데이터(member 테이블 등) 유출 여부 및 로그 상세 확인 필요.
