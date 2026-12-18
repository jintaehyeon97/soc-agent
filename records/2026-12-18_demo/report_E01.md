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

## 분석 (에이전트 작성, 요원 확인 필요)

제목 제안: [누리통신] SQL 인젝션 공격 차단 요청

### 개요
- 일시: 2026-12-14 09:12
- 고객사: 누리통신
- 출발지 IP: 203.0.113.21
- 내용: SQL 인젝션 공격 도구(sqlmap)를 이용해 게시판(/board/view) 대상 UNION SELECT 구문 및 인젝션 시도가 발생함.

### 근거 로그
- [1] 203.0.113.21 "GET /board/view?id=1 UNION SELECT user,pw FROM member--" 200 "sqlmap/1.8"

### 판단
- 공격 시도: `UNION SELECT user,pw FROM member--` 구문을 포함한 SQL 인젝션 요청으로 명백한 공격 시도임.
- 성공 여부: 응답 코드 200으로 성공 응답이 확인되어 공격이 통했을 가능성이 있음.

### 권고
- 차단 대상 IP: 203.0.113.21
- 고객사 협조 사항: DB 유출 여부 확인 및 WAF 차단 룰 적용 요망
