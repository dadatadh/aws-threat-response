"""탐지 규칙 테스트. 잡아야 할 것과 잡지 말아야 할 것을 함께 확인한다."""
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from threat_response.cli import show
from threat_response.rules import actor_of, detect, is_admin_document

EVENTS = json.loads((Path(__file__).parent / "fixtures" / "attack_events.json").read_text(encoding="utf-8"))
ADMIN_DOC = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def _event(name, source="iam.amazonaws.com", actor="dev-kim", **extra):
    return {"eventName": name, "eventSource": source, "userIdentity": {"type": "IAMUser", "userName": actor}, **extra}


def _ingress(proto="tcp", low=22, high=22, v4=(), v6=()):
    perm = {"ipProtocol": proto, "fromPort": low, "toPort": high,
            "ipRanges": {"items": [{"cidrIp": c} for c in v4]}, "ipv6Ranges": {"items": [{"cidrIpv6": c} for c in v6]}}
    return _event("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com",
                  requestParameters={"groupId": "sg-1", "ipPermissions": {"items": [perm]}})


def test_attack_scenario_raises_one_alert_per_step_and_ignores_normal_changes():
    result = [[(a.rule_id, a.severity) for a in detect(e)] for e in EVENTS]
    assert result == [
        [("DET-01", "CRITICAL")], [("DET-02", "HIGH")], [("DET-03", "CRITICAL")], [("DET-04", "CRITICAL")],
        [("DET-05", "CRITICAL")], [("DET-04", "MEDIUM")],
        [], [], [],  # 회사 IP 에만 SSH 허용, 443 개방, 읽기 전용 권한 부여는 정상
    ]


def test_eventbridge_envelope_gives_same_result():
    assert detect({"source": "aws.iam", "detail": EVENTS[2]}) == detect(EVENTS[2])


@pytest.mark.parametrize("extra, severity", [
    ({"responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "Yes"}}, "HIGH"),
    ({"responseElements": {"ConsoleLogin": "Success"}}, "CRITICAL"),  # MFA 정보가 없으면 안전하다고 보지 않는다
    ({"responseElements": {"ConsoleLogin": "Failure"}}, "MEDIUM"),
])
def test_root_login_severity(extra, severity):
    event = {"eventName": "ConsoleLogin", "userIdentity": {"type": "Root"}, **extra}
    assert [a.severity for a in detect(event)] == [severity]


def test_normal_user_login_is_ignored():
    assert detect(_event("ConsoleLogin", "signin.amazonaws.com", responseElements={"ConsoleLogin": "Success"})) == []


def test_own_access_key_is_medium_even_without_request_parameters():
    assert [a.severity for a in detect(_event("CreateAccessKey", requestParameters=None))] == ["MEDIUM"]


def test_root_access_key_is_critical():
    event = {"eventName": "CreateAccessKey", "userIdentity": {"type": "Root"}, "requestParameters": None}
    assert [a.severity for a in detect(event)] == ["CRITICAL"]


@pytest.mark.parametrize("name, key", [("PutUserPolicy", "userName"), ("CreatePolicyVersion", "policyArn")])
def test_self_written_admin_policy_is_detected(name, key):
    params = {key: "arn:aws:iam::111122223333:policy/my-policy", "policyDocument": ADMIN_DOC}
    assert [a.rule_id for a in detect(_event(name, requestParameters=params))] == ["DET-03"]


def test_admin_document_judgement():
    assert is_admin_document(quote(ADMIN_DOC))  # URL 인코딩된 문서도 읽는다
    assert not is_admin_document(ADMIN_DOC.replace("Allow", "Deny"))
    assert not is_admin_document(json.dumps({"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}))
    assert not is_admin_document(None) and not is_admin_document("깨진 문서")


def test_trail_scope_reduction():
    src = "cloudtrail.amazonaws.com"
    reduced = _event("UpdateTrail", src, requestParameters={"name": "t", "isMultiRegionTrail": False})
    assert [a.severity for a in detect(reduced)] == ["HIGH"]
    assert detect(_event("UpdateTrail", src, requestParameters={"name": "t", "s3BucketName": "b"})) == []


@pytest.mark.parametrize("event, hit", [
    (_ingress(v6=["::/0"]), True),
    (_ingress(proto="-1", low=None, high=None, v4=["0.0.0.0/0"]), True),
    (_ingress(low=0, high=65535, v4=["0.0.0.0/0"]), True),
    (_ingress(proto="udp", v4=["0.0.0.0/0"]), False),
    (_ingress(v4=["10.0.0.0/8"]), False),
])
def test_port_exposure(event, hit):
    assert bool(detect(event)) is hit


def test_actor_never_contains_account_id():
    role = {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/scanner/run-1"}
    assert actor_of({"userIdentity": role}) == "scanner/run-1"


def test_output_does_not_leak_account_id(capsys):
    show(EVENTS)
    out = capsys.readouterr().out
    assert "경보 6건" in out and "111122223333" not in out


def test_history_fetch_pages_and_removes_duplicates():
    pytest.importorskip("boto3")
    from threat_response.history import EVENT_NAMES, fetch

    class Client:
        def lookup_events(self, **kw):
            if kw["LookupAttributes"][0]["AttributeValue"] != "StopLogging":
                return {"Events": []}
            n = 2 if "NextToken" in kw else 1
            event = {"eventID": f"e{n}", "eventTime": f"2026-01-0{n}T00:00:00Z", "eventName": "StopLogging"}
            return {"Events": [{"CloudTrailEvent": json.dumps(event)}], **({} if n == 2 else {"NextToken": "t"})}

    class Session:
        def client(self, *a, **kw):
            return Client()

    assert "StopLogging" in EVENT_NAMES
    assert [e["eventID"] for e in fetch(Session(), ["r1", "r2"], 30, pause=0)] == ["e1", "e2"]


def test_root_login_recorded_in_another_signin_region_is_found():
    """루트 로그인은 us-east-2, us-west-2 에 기록될 수도 있다. 작업 리전만 보면 놓친다."""
    pytest.importorskip("boto3")
    from threat_response.history import fetch

    asked = []

    class Client:
        def __init__(self, region):
            self.region = region

        def lookup_events(self, **kw):
            name = kw["LookupAttributes"][0]["AttributeValue"]
            asked.append((self.region, name))
            if (self.region, name) != ("us-west-2", "ConsoleLogin"):
                return {"Events": []}
            event = {**EVENTS[0], "awsRegion": "us-west-2"}
            return {"Events": [{"CloudTrailEvent": json.dumps(event)}]}

    class Session:
        def client(self, _, region_name):
            return Client(region_name)

    events = fetch(Session(), ["us-east-1", "ap-northeast-2"], 30, pause=0)
    assert [a.rule_id for e in events for a in detect(e)] == ["DET-01"]
    assert ("us-west-2", "StopLogging") not in asked  # 로그인 리전에서는 로그인만 조회한다
    assert len(asked) == len(set(asked))
