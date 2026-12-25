# aws-threat-response

AWS 계정의 위험 행동을 CloudTrail 이벤트에서 탐지하고, 알림과 차단까지 자동화하는 프로젝트입니다.
현재 **1단계(탐지 규칙)** 를 진행 중입니다.

## 왜 만들었나

앞서 만든 [aws-isms-evidence](https://github.com/dadatadh/aws-isms-evidence)는 "설정이 안전한가"를 매달 점검합니다.
그런데 점검과 점검 사이에 누가 SSH를 열거나 감사 로그를 끄면 다음 점검까지 알 수 없습니다.
이 프로젝트는 그 사이를 메우기 위해 **행동이 일어난 시점**을 봅니다.

> 저장소의 이벤트 예시는 모두 가상입니다. 실제 계정의 로그는 올리지 않습니다.

## 탐지 규칙

| ID | 탐지 | 심각도 | MITRE ATT&CK |
|---|---|---|---|
| DET-01 | 루트 콘솔 로그인 | MFA 없음 CRITICAL · 있음 HIGH · 실패 MEDIUM | T1078.004 |
| DET-02 | 액세스 키 생성 | 루트 CRITICAL · 다른 사용자 HIGH · 본인 MEDIUM | T1098.001 |
| DET-03 | 관리자 권한 부여 (관리형 정책, 직접 작성한 정책) | CRITICAL | T1098.003 |
| DET-04 | CloudTrail 중지·삭제·범위 축소 | CRITICAL ~ MEDIUM | T1685.002 |
| DET-05 | 위험 포트를 인터넷 전체에 개방 | CRITICAL | T1686.001 |

- **실패한 시도도 경보로 남깁니다.** 권한이 없어 막혔더라도 감사 로그를 끄려 했다면 침해 징후입니다. 심각도만 MEDIUM으로 낮춥니다.
- MITRE 번호는 v19 기준입니다. 로그 훼손과 클라우드 방화벽 기법은 이 버전에서 번호가 바뀌었습니다(이전 T1562.008, T1562.007).

## 실행

```bash
pip install -e ".[dev]"
python -m threat_response demo                # AWS 없이 가상 공격 이벤트로 실행
python -m threat_response history --days 30   # 내 계정의 과거 이벤트 검사 (읽기 전용, 무료)
pytest -q
```

`history`에 필요한 권한은 `cloudtrail:LookupEvents` 하나입니다.

## 실계정 검증에서 발견한 것

| 발견 | 원인 | 개선 |
|---|---|---|
| 루트로 작업한 기록은 있는데 루트 로그인 경보가 없음 | 로그인 이벤트는 작업한 리전이 아니라 AWS가 로그인을 처리한 리전에 기록됨. 루트는 us-east-1, us-east-2, us-west-2 중 하나 | 로그인 이벤트는 로그인 리전 5곳을 함께 조회. 2단계 경보도 이 리전들에 배포해야 함 |

## 아직 잡지 못하는 것

- `AddUserToGroup`으로 관리자 그룹에 넣는 경우: 이벤트에 그룹의 권한이 없어, 그룹 정책을 따로 조회해야 합니다.
- `ModifySecurityGroupRules`로 기존 규칙을 전체 개방으로 바꾸는 경우
- 권한 거부로 요청 내용이 기록되지 않은 경우: 이벤트 이름만으로 판단하는 DET-02, DET-04만 탐지합니다.

## 로드맵

- [x] 1단계 탐지 규칙 5종과 테스트
- [ ] 과거 이벤트로 규칙 검증
- [ ] 2단계 Terraform으로 EventBridge·Lambda·SNS 배포, 이메일 경보
- [ ] 3단계 공격을 흉내 내 탐지 여부와 걸린 시간 측정
- [ ] 4단계 포트 전체 개방 자동 차단, 사고 대응 보고서
