"""Lambda 진입점: EventBridge 이벤트를 규칙으로 판정하고, 경보가 있으면 SNS 로 보낸다."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from threat_response.message import body, lag_seconds, subject
from threat_response.rules import detect


def handler(event: dict, context=None, sns=None) -> dict:
    alerts = detect(event)
    if not alerts:
        return {"alerts": 0}
    now = datetime.now(timezone.utc)
    for a in alerts:  # CloudWatch Logs 에 남겨 나중에 검색하고 탐지 시간을 잴 수 있게 한다
        print(json.dumps({**a.to_dict(), "lag_seconds": lag_seconds(a, now)}, ensure_ascii=False))
    if sns is None:
        import boto3
        sns = boto3.client("sns")
    # 이벤트 하나에 메일 하나. 실패하면 예외를 그대로 올려 Lambda 가 재시도하고 오류 경보가 울리게 한다
    sns.publish(TopicArn=os.environ["ALERT_TOPIC_ARN"], Subject=subject(alerts), Message=body(alerts, now))
    return {"alerts": len(alerts)}
