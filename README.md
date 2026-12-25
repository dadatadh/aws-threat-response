# aws-threat-response

AWS 계정의 위험 행동을 CloudTrail 이벤트에서 탐지하고, 알림과 차단까지 자동화하는 프로젝트입니다.
현재 **1단계(탐지 규칙과 실계정 검증)** 를 마쳤고, 2단계(이메일 경보)를 배포하고 있습니다.

## 왜 만들었나

앞서 만든 [aws-isms-evidence](https://github.com/dadatadh/aws-isms-evidence)는 "설정이 안전한가"를 매달 점검합니다.
그런데 점검과 점검 사이에 누가 SSH를 열거나 감사 로그를 끄면 다음 점검까지 알 수 없습니다.
이 프로젝트는 그 사이를 메우기 위해 **행동이 일어난 시점**을 봅니다.

> 저장소의 이벤트 예시는 모두 가상입니다. 실제 계정의 로그는 올리지 않습니다.

## 구조

```mermaid
flowchart LR
  A[위험 행동] --> B[CloudTrail]
  B --> C[EventBridge<br/>로그인 리전 5곳]
  B --> D[EventBridge<br/>서울]
  C -->|이벤트 전달| D
  D --> E[Lambda<br/>규칙 판정]
  E -->|경보| F[SNS 이메일]
  E -.오류 발생.-> G[CloudWatch 경보] -.-> F
```

- **여러 리전을 보는 이유:** IAM 이벤트는 us-east-1에, 로그인 이벤트는 AWS의 로그인 리전에 기록됩니다. 서울에만 설치하면 루트 로그인과 권한 변경을 놓칩니다.
- **탐지기도 감시합니다.** Lambda가 실패하면 경보가 조용히 사라지므로, 실패 자체를 이메일로 알립니다.
- 감시할 이벤트 목록은 [`watch.json`](src/threat_response/watch.json) 하나로 관리합니다. 코드와 Terraform이 같은 파일을 읽습니다.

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

## 배포

AWS CloudShell에서 실행합니다. 만들 자원을 먼저 보여 주고, `yes`를 입력해야 설치합니다.

```bash
bash infra/deploy.sh           # 설치·변경
bash infra/deploy.sh destroy   # 삭제
```

- Lambda 권한은 자기 로그 쓰기와 경보 토픽 발행뿐입니다.
- 이메일 주소는 코드에 적지 않습니다. Terraform 상태 파일은 공개 차단, HTTPS 강제, 버전 관리를 켠 S3 버킷에 둡니다.

## 실계정 검증

2026-12-25에 개인 실습 계정의 최근 30일 이벤트 17건을 `history`로 검사했습니다. 12월 초 실습 환경을 만들며 실제로 한 행동을 규칙이 모두 찾아냈습니다.

| 규칙 | 경보 | 실제 행동 |
|---|---|---|
| DET-01 | 4건 | 루트 콘솔 로그인 |
| DET-02 | 1건 | 서비스 계정의 액세스 키 생성 |
| DET-03 | 2건 | 사용자와 그룹에 AdministratorAccess 연결 |
| DET-04 | 1건 | 트레일 생성 직후 이벤트 선택기 설정 |
| DET-05 | 2건 | 보안그룹의 SSH, RDP 전체 개방 |

### 검증하며 고친 것

| 발견 | 원인 | 개선 |
|---|---|---|
| 루트로 작업한 기록은 있는데 루트 로그인 경보가 없음 | 로그인 이벤트는 작업한 리전이 아니라 AWS가 로그인을 처리한 리전에 기록됨. 루트는 us-east-1, us-east-2, us-west-2 중 하나 | 로그인 이벤트는 로그인 리전 5곳을 함께 조회해 루트 로그인 4건을 찾음. 2단계 경보도 이 리전들에 배포 |

## 아직 잡지 못하는 것

- `AddUserToGroup`으로 관리자 그룹에 넣는 경우: 이벤트에 그룹의 권한이 없어, 그룹 정책을 따로 조회해야 합니다.
- `ModifySecurityGroupRules`로 기존 규칙을 전체 개방으로 바꾸는 경우
- 감시 리전 밖에서 보안그룹을 여는 경우: 서울과 로그인 리전 5곳만 봅니다.
- 공격자가 EventBridge 규칙이나 Lambda를 직접 지우는 경우
- 권한 거부로 요청 내용이 기록되지 않은 경우: 이벤트 이름만으로 판단하는 DET-02, DET-04만 탐지합니다.

## 로드맵

- [x] 1단계 탐지 규칙 5종과 테스트
- [x] 과거 이벤트로 규칙 검증
- [ ] 2단계 Terraform으로 EventBridge·Lambda·SNS 배포, 이메일 경보
- [ ] 3단계 공격을 흉내 내 탐지 여부와 걸린 시간 측정
- [ ] 4단계 포트 전체 개방 자동 차단, 사고 대응 보고서
