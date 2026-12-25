"""탐지율 계산이 정확한지 확인한다. 계산이 틀리면 결과 숫자를 믿을 수 없다."""
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("boto3")
from threat_response.simulate import Action, match, report

T0 = datetime(2026, 12, 26, 1, 0, 0, 400000, tzinfo=timezone.utc)


def _action(sec, rule="DET-05", name="AuthorizeSecurityGroupIngress", label="SSH 전체 개방"):
    start = T0 + timedelta(seconds=sec)
    return Action(label, name, rule, start, start + timedelta(milliseconds=300))


def _alert(sec, rule="DET-05", name="AuthorizeSecurityGroupIngress", lag=2):
    time = (T0 + timedelta(seconds=sec)).replace(microsecond=0)
    return {"time": time.isoformat().replace("+00:00", "Z"), "rule_id": rule, "event_name": name, "lag_seconds": lag}


def test_missed_attack_lowers_detection_rate():
    actions = [_action(0), _action(10), _action(20)]
    assert match(actions, [_alert(20, lag=5), _alert(0, lag=1)]) == []
    text = report(actions, [])
    assert "탐지율: 2/3 (67%)" in text and "평균 3.0초" in text and "최대 5초" in text
    assert "놓침: 01:00:10 UTC SSH 전체 개방" in text


def test_alert_on_normal_action_is_counted_as_false_positive():
    actions = [_action(0), _action(10, rule=None, label="443 전체 개방 (정상)")]
    match(actions, [_alert(0), _alert(10)])
    text = report(actions, [])
    assert "탐지율: 1/1 (100%)" in text and "오탐: 정상 행동 1건 중 1건" in text


def test_unrelated_alert_is_reported_not_counted():
    actions = [_action(0)]
    other = _alert(0, rule="DET-02", name="CreateAccessKey")
    left = match(actions, [other])
    text = report(actions, left)
    assert left == [other] and "탐지율: 0/1 (0%)" in text and "짝이 없는 경보" in text
