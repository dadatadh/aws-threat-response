"""Lambda 와 이메일 문구 테스트. 가짜 SNS 를 넣어 AWS 없이 확인한다."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from threat_response.handler import handler
from threat_response.message import FIRST_STEPS, body, lag_seconds, subject
from threat_response.rules import detect

ROOT = Path(__file__).parents[1]
EVENTS = json.loads((ROOT / "tests" / "fixtures" / "attack_events.json").read_text(encoding="utf-8"))


class FakeSNS:
    def __init__(self, error=None):
        self.sent, self.error = [], error

    def publish(self, **kw):
        if self.error:
            raise self.error
        self.sent.append(kw)


@pytest.fixture(autouse=True)
def topic(monkeypatch):
    monkeypatch.setenv("ALERT_TOPIC_ARN", "arn:topic")


def test_alert_is_published_once_per_event():
    sns = FakeSNS()
    assert handler({"source": "aws.cloudtrail", "detail": EVENTS[3]}, sns=sns) == {"alerts": 1}
    assert len(sns.sent) == 1 and sns.sent[0]["TopicArn"] == "arn:topic"
    assert "기록 중지" in sns.sent[0]["Message"]


def test_normal_event_sends_nothing():
    sns = FakeSNS()
    assert handler({"detail": EVENTS[8]}, sns=sns) == {"alerts": 0} and sns.sent == []


def test_publish_failure_is_not_hidden():
    """조용히 넘어가면 경보가 사라진 것을 아무도 모른다. 예외를 올려야 재시도와 오류 경보가 동작한다."""
    with pytest.raises(RuntimeError):
        handler({"detail": EVENTS[3]}, sns=FakeSNS(RuntimeError("SNS 장애")))


def test_subject_follows_sns_limits():
    for event in EVENTS:
        if alerts := detect(event):
            text = subject(alerts * 3)
            assert text.isascii() and len(text) < 100 and text.startswith("[")


def test_body_has_first_steps_lag_and_no_account_id():
    alerts = [a for e in EVENTS for a in detect(e)]
    assert {a.rule_id for a in alerts} == set(FIRST_STEPS)
    first = datetime.fromisoformat(alerts[0].time.replace("Z", "+00:00"))
    assert lag_seconds(alerts[0], first + timedelta(seconds=42)) == 42
    text = body(alerts, datetime.now(timezone.utc))
    assert "먼저 할 일" in text and "111122223333" not in text


def test_deployment_uses_same_watch_list_as_code():
    tf = (ROOT / "infra" / "main.tf").read_text(encoding="utf-8")
    assert "threat_response/watch.json" in tf and "threat_response.handler.handler" in tf
