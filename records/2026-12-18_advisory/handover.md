# 인수인계 노트

## 요약
- 받은 이벤트 8건: 알리지 않고 기록 2건, 알림 1건, 차단 요청 4건, 정정 1건
- 차단 요청 4건: 승인 후 발송 1건, 사전 승인으로 발송 1건, 사전 승인 차단 후 해제 1건, 승인 대기 1건

## 오늘 처리
- 09:05 누리통신 CMD_INJECTION 203.0.113.101: notify (ADVISORY_HIT)
- 09:12 누리통신 CMD_INJECTION 203.0.113.104: ask_approval (approved: 차단 요청 발송)
- 09:18 누리통신 CMD_INJECTION 203.0.113.105: ask_approval (auto-approved: 주의보 ADV-2026-12A 사전 승인으로 차단 요청 발송 (1/2))
- 09:20 누리통신 CMD_INJECTION 203.0.113.106: ask_approval (released: 사전 승인으로 차단했다가 고객사 확인으로 해제)
- 09:23 누리통신 CMD_INJECTION 203.0.113.107: ask_approval (pending: 사전 승인 상한(2건) 도달, 승인 대기)

## 주의보
- ADV-2026-12A (누리통신 /upload): 해당 이벤트 7건, 출발지 7곳
  - 사전 승인으로 차단한 출발지 1곳, 확인 필요: 203.0.113.105

## 넘기는 일
- 승인 대기: 203.0.113.107 (CMD_INJECTION)
