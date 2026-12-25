"""경보 이메일 문구. 받은 사람이 바로 움직일 수 있게 '먼저 할 일'을 함께 보낸다."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from threat_response.rules import Alert

KST = timezone(timedelta(hours=9))
ORDER = ("CRITICAL", "HIGH", "MEDIUM")
FIRST_STEPS = {
    "DET-01": "본인이 로그인한 것이 아니면 루트 비밀번호와 MFA 를 바꾸고, 같은 시각 이후의 루트 활동을 확인",
    "DET-02": "요청한 키가 아니면 새 키를 비활성화하고, 키를 만든 사용자의 자격증명도 확인",
    "DET-03": "승인된 변경이 아니면 권한을 떼고, 권한을 준 사람과 받은 사람의 활동을 확인",
    "DET-04": "승인된 변경이 아니면 CloudTrail 기록을 다시 켜고, 기록이 끊긴 시간대를 확인",
    "DET-05": "승인된 변경이 아니면 규칙을 삭제하고, 연결된 서버의 접속 기록을 확인",
}


def _parse(utc: str) -> datetime | None:
    try:
        return datetime.fromisoformat(utc.replace("Z", "+00:00"))
    except ValueError:
        return None


def kst(utc: str) -> str:
    t = _parse(utc)
    return f"{t.astimezone(KST):%m-%d %H:%M:%S}" if t else utc


def lag_seconds(alert: Alert, now: datetime) -> int | None:
    """행동이 일어난 뒤 경보를 만들기까지 걸린 시간."""
    t = _parse(alert.time)
    return int((now - t).total_seconds()) if t else None


def subject(alerts: list[Alert]) -> str:
    """SNS 이메일 제목은 ASCII 100자 미만만 허용되므로 영어로 쓴다."""
    top = min(alerts, key=lambda a: ORDER.index(a.severity))
    more = f" (+{len(alerts) - 1})" if len(alerts) > 1 else ""
    return f"[{top.severity}] {top.rule_id} {top.event_name}{more}".encode("ascii", "ignore").decode()[:99]


def body(alerts: list[Alert], now: datetime) -> str:
    first = alerts[0]
    lag = lag_seconds(first, now)
    lines = ["AWS 계정에서 위험 행동이 감지되었습니다.", ""]
    for a in alerts:
        lines += [f"[{a.severity}] {a.rule_id} {a.title}", f"  내용: {a.detail}"]
    lines += [
        "",
        f"행위자: {first.actor}",
        f"접속 IP: {first.source_ip or '-'}",
        f"리전: {first.region or '-'}",
        f"발생 시각: {kst(first.time)} (KST)",
        f"탐지까지 걸린 시간: {lag}초" if lag is not None else "탐지까지 걸린 시간: 알 수 없음",
        f"이벤트: {first.event_name} / {first.event_id}",
        f"MITRE ATT&CK: {', '.join(dict.fromkeys(a.mitre for a in alerts))}",
        "",
        "먼저 할 일",
    ]
    lines += [f"- {FIRST_STEPS[rule]}" for rule in dict.fromkeys(a.rule_id for a in alerts)]
    return "\n".join(lines)
