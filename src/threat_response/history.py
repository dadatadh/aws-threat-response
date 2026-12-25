"""CloudTrail 이벤트 기록(최근 90일)에서 규칙과 관련된 이벤트를 읽는다. 조회만 하며 요금이 없다."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import boto3

EVENT_NAMES = (
    "ConsoleLogin", "CreateAccessKey",
    "AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy",
    "PutUserPolicy", "PutGroupPolicy", "PutRolePolicy", "CreatePolicy", "CreatePolicyVersion",
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "AuthorizeSecurityGroupIngress",
)

# 로그인 이벤트는 작업한 리전이 아니라 AWS 가 로그인을 처리한 리전에 기록된다.
# 루트: us-east-1, us-east-2, us-west-2 중 하나 / IAM 사용자: us-east-1, us-east-2, eu-north-1, ap-southeast-2 등
SIGNIN_REGIONS = ("us-east-1", "us-east-2", "us-west-2", "eu-north-1", "ap-southeast-2")


def fetch(session: boto3.Session, regions: list[str], days: int, pause: float = 0.6) -> list[dict]:
    """이벤트 이름별로 조회한다. LookupEvents 는 초당 2회 제한이 있어 호출 사이에 쉰다."""
    start = datetime.now(timezone.utc) - timedelta(days=days)
    found: dict[str, dict] = {}
    for region in dict.fromkeys([*regions, *SIGNIN_REGIONS]):
        client = session.client("cloudtrail", region_name=region)
        for name in EVENT_NAMES if region in regions else ("ConsoleLogin",):
            args = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}], "StartTime": start}
            while True:
                page = client.lookup_events(**args)
                time.sleep(pause)
                for item in page.get("Events", []):
                    event = json.loads(item["CloudTrailEvent"])
                    found[event.get("eventID", item.get("EventId"))] = event
                if not page.get("NextToken"):
                    break
                args["NextToken"] = page["NextToken"]
    return sorted(found.values(), key=lambda e: e.get("eventTime", ""))
