"""3단계: 공격자가 할 만한 행동을 시험용 자원에 반복하고, 탐지율과 탐지 시간을 잰다.

  python -m threat_response simulate --rounds 5
  python -m threat_response simulate --cleanup     # 도중에 끊겼을 때 시험용 자원만 삭제

안전장치
- 이름이 threat-sim 으로 시작하는 시험용 자원만 만들고 바꾸며, 끝나면 모두 지운다.
- 관리자 권한을 붙이는 사용자에게는 비밀번호도 키도 만들지 않는다. 키를 만드는 사용자에게는 권한을 주지 않는다.
- 시험용 트레일은 기록을 켜지 않는다. 실제 감사 로그(org-audit-trail)는 건드리지 않는다.
"""
from __future__ import annotations

import json
import statistics
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

from threat_response.rules import ADMIN_POLICY

REGION = "ap-northeast-2"
LOG_GROUP = "/aws/lambda/threat-response-detector"
ADMIN_USER, KEY_USER = "threat-sim-admin", "threat-sim-key"
TRAIL = GROUP = "threat-sim"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ALLOW_ALL = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


@dataclass
class Action:
    """시험 행동 하나. rule 이 None 이면 경보가 울리면 안 되는 정상 행동이다."""
    label: str
    event_name: str
    rule: str | None
    start: datetime
    end: datetime
    alert: dict | None = field(default=None)


def match(actions: list[Action], alerts: list[dict]) -> list[dict]:
    """행동과 경보를 이벤트 이름과 시각으로 짝짓고, 짝이 없는 경보를 돌려준다."""
    left = sorted(alerts, key=lambda a: a["time"])
    slack = timedelta(seconds=1)  # CloudTrail 시각은 초 단위로 잘린다
    for act in actions:
        for a in left:
            t = datetime.fromisoformat(a["time"].replace("Z", "+00:00"))
            if a["event_name"] == act.event_name and act.start - slack <= t <= act.end + slack:
                act.alert = a
                left.remove(a)
                break
    return left


def report(actions: list[Action], unexpected: list[dict]) -> str:
    bad = [a for a in actions if a.rule]
    normal = [a for a in actions if not a.rule]
    hit = [a for a in bad if a.alert and a.alert["rule_id"] == a.rule]
    lines = ["| 규칙 | 행동 | 시도 | 탐지 | 평균 | 최대 |", "|---|---|---|---|---|---|"]
    for rule, label in dict.fromkeys((a.rule, a.label) for a in bad):
        tried = [a for a in bad if a.label == label]
        lags = [a.alert["lag_seconds"] for a in tried if a in hit]
        times = f"{statistics.mean(lags):.1f}초 | {max(lags)}초" if lags else "- | -"
        lines.append(f"| {rule} | {label} | {len(tried)} | {len(lags)} | {times} |")
    lines.append("")
    if bad:
        lines.append(f"탐지율: {len(hit)}/{len(bad)} ({len(hit) / len(bad):.0%})")
    if hit:
        lags = [a.alert["lag_seconds"] for a in hit]
        lines.append(f"탐지 시간: 평균 {statistics.mean(lags):.1f}초, 중앙값 {statistics.median(lags):.0f}초, 최대 {max(lags)}초")
    lines.append(f"오탐: 정상 행동 {len(normal)}건 중 {sum(a.alert is not None for a in normal)}건")
    lines += [f"놓침: {a.start:%H:%M:%S} UTC {a.label}" for a in bad if a not in hit]
    lines += [f"짝이 없는 경보: {a['time']} {a['rule_id']} {a['event_name']}" for a in unexpected]
    return "\n".join(lines)


def _ignore(call, *codes, **kw):
    try:
        return call(**kw)
    except ClientError as e:
        if e.response["Error"]["Code"] not in codes:
            raise
        return None


class Lab:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.iam = session.client("iam")
        self.ec2 = session.client("ec2", region_name=REGION)
        self.trail = session.client("cloudtrail", region_name=REGION)
        self.s3 = session.client("s3", region_name=REGION)
        self.account = session.client("sts").get_caller_identity()["Account"]
        self.bucket = f"threat-sim-{self.account}-apne2"
        self.sg = ""

    def setup(self) -> None:
        for user in (ADMIN_USER, KEY_USER):
            self.iam.create_user(UserName=user, Tags=[{"Key": "purpose", "Value": "threat-simulation"}])
        vpc = self.ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
        self.sg = self.ec2.create_security_group(GroupName=GROUP, VpcId=vpc,
                                                 Description="threat simulation, not attached")["GroupId"]
        self.s3.create_bucket(Bucket=self.bucket, CreateBucketConfiguration={"LocationConstraint": REGION})
        arn = f"arn:aws:s3:::{self.bucket}"
        cloudtrail = {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}}
        source = {"aws:SourceArn": f"arn:aws:cloudtrail:{REGION}:{self.account}:trail/{TRAIL}"}
        self.s3.put_bucket_policy(Bucket=self.bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {**cloudtrail, "Action": "s3:GetBucketAcl", "Resource": arn,
             "Condition": {"StringEquals": source}},
            {**cloudtrail, "Action": "s3:PutObject", "Resource": f"{arn}/AWSLogs/{self.account}/*",
             "Condition": {"StringEquals": {**source, "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ]}))
        for attempt in range(6):  # 버킷 정책이 적용될 때까지 몇 초 걸릴 수 있다
            try:
                self.trail.create_trail(Name=TRAIL, S3BucketName=self.bucket, IsMultiRegionTrail=False)
                return  # 기록은 켜지 않는다
            except ClientError as e:
                if e.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 5:
                    raise
                time.sleep(5)

    def cleanup(self) -> None:
        """남아 있는 시험용 자원만 지운다. 여러 번 실행해도 된다."""
        gone = "NoSuchEntity"
        for user in (ADMIN_USER, KEY_USER):
            if _ignore(self.iam.get_user, gone, UserName=user) is None:
                continue
            for k in self.iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
                self.iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
            for p in self.iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
                self.iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
            for name in self.iam.list_user_policies(UserName=user)["PolicyNames"]:
                self.iam.delete_user_policy(UserName=user, PolicyName=name)
            self.iam.delete_user(UserName=user)
        for g in self.ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [GROUP]}])["SecurityGroups"]:
            self.ec2.delete_security_group(GroupId=g["GroupId"])
        # 없는 트레일을 지우려 하면 그 실패도 DET-04 경보가 되므로, 있을 때만 지운다
        if self.trail.describe_trails(trailNameList=[TRAIL])["trailList"]:
            self.trail.delete_trail(Name=TRAIL)
        if _ignore(self.s3.head_bucket, "404", "NoSuchBucket", Bucket=self.bucket) is not None:
            for obj in self.s3.list_objects_v2(Bucket=self.bucket).get("Contents", []):
                self.s3.delete_object(Bucket=self.bucket, Key=obj["Key"])
            self.s3.delete_bucket(Bucket=self.bucket)

    def _ingress(self, port: int, cidr: str) -> list[dict]:
        return [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}]

    def _denied_stop(self, key: dict) -> tuple[datetime, datetime]:
        """권한이 없는 키로 로그 중지를 시도한다. 새 키는 몇 초 뒤부터 쓸 수 있어 될 때까지 다시 해 본다."""
        thief = self.session.client("cloudtrail", region_name=REGION, aws_access_key_id=key["AccessKeyId"],
                                    aws_secret_access_key=key["SecretAccessKey"])
        for _ in range(15):
            start = _now()
            try:
                thief.stop_logging(Name=TRAIL)
            except ClientError as e:
                if e.response["Error"]["Code"].startswith("AccessDenied"):
                    return start, _now()
                time.sleep(3)
            else:
                raise RuntimeError("권한이 없어야 할 사용자가 트레일을 중지했습니다. 시험을 멈춥니다.")
        raise RuntimeError("새 액세스 키가 활성화되지 않았습니다.")

    def one_round(self, pause: float) -> list[Action]:
        done: list[Action] = []

        def act(label, event_name, rule, call, **kw):
            start = _now()
            result = call(**kw)
            done.append(Action(label, event_name, rule, start, _now()))
            time.sleep(pause)
            return result

        key = act("다른 사용자의 액세스 키 생성", "CreateAccessKey", "DET-02",
                  self.iam.create_access_key, UserName=KEY_USER)["AccessKey"]
        try:
            start, end = self._denied_stop(key)
            done.append(Action("권한 없는 키로 로그 중지 시도", "StopLogging", "DET-04", start, end))
            time.sleep(pause)
        finally:
            self.iam.delete_access_key(UserName=KEY_USER, AccessKeyId=key["AccessKeyId"])

        act("관리자 정책 연결", "AttachUserPolicy", "DET-03",
            self.iam.attach_user_policy, UserName=ADMIN_USER, PolicyArn=ADMIN_POLICY)
        self.iam.detach_user_policy(UserName=ADMIN_USER, PolicyArn=ADMIN_POLICY)
        act("모든 작업을 허용하는 정책 작성", "PutUserPolicy", "DET-03",
            self.iam.put_user_policy, UserName=ADMIN_USER, PolicyName="sim", PolicyDocument=ALLOW_ALL)
        self.iam.delete_user_policy(UserName=ADMIN_USER, PolicyName="sim")
        act("감사 로그 중지", "StopLogging", "DET-04", self.trail.stop_logging, Name=TRAIL)

        # 위험 행동 1건과 정상 행동 3건. 정상 행동에 경보가 울리면 오탐이다
        for label, rule, port, cidr in (("SSH 전체 개방", "DET-05", 22, "0.0.0.0/0"),
                                        ("443 전체 개방 (정상)", None, 443, "0.0.0.0/0"),
                                        ("사내 대역에만 SSH 허용 (정상)", None, 22, "10.0.0.0/8")):
            perms = self._ingress(port, cidr)
            act(label, "AuthorizeSecurityGroupIngress", rule,
                self.ec2.authorize_security_group_ingress, GroupId=self.sg, IpPermissions=perms)
            self.ec2.revoke_security_group_ingress(GroupId=self.sg, IpPermissions=perms)
        act("읽기 전용 권한 부여 (정상)", "AttachUserPolicy", None,
            self.iam.attach_user_policy, UserName=ADMIN_USER, PolicyArn=READ_ONLY)
        self.iam.detach_user_policy(UserName=ADMIN_USER, PolicyArn=READ_ONLY)
        return done


def _now() -> datetime:
    return datetime.now(timezone.utc)


def read_alerts(logs, since: datetime) -> list[dict]:
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=LOG_GROUP, filterPattern='"lag_seconds"', startTime=int(since.timestamp() * 1000))
    return [json.loads(e["message"]) for page in pages for e in page["events"]]


def run(session: boto3.Session, rounds: int, pause: float = 3.0, wait: float = 900.0) -> str:
    logs = session.client("logs", region_name=REGION)
    lab = Lab(session)
    lab.cleanup()  # 지난 시험이 도중에 끊겼을 때를 대비
    began = _now()
    actions: list[Action] = []
    try:
        print("시험용 자원을 만듭니다.")
        lab.setup()
        time.sleep(pause)
        for i in range(1, rounds + 1):
            print(f"공격 시험 {i}/{rounds}회")
            actions += lab.one_round(pause)
        start = _now()
        lab.trail.delete_trail(Name=TRAIL)
        actions.append(Action("트레일 삭제", "DeleteTrail", "DET-04", start, _now()))
    finally:
        print("시험용 자원을 지웁니다.")
        lab.cleanup()

    print("경보 기록을 기다립니다. 최대 15분이며, 모두 잡히면 바로 끝납니다.")
    deadline = time.monotonic() + wait
    while True:
        for a in actions:
            a.alert = None
        unexpected = match(actions, read_alerts(logs, began))
        caught, total = sum(1 for a in actions if a.rule and a.alert), sum(1 for a in actions if a.rule)
        print(f"  {caught}/{total}건 탐지")
        if caught == total or time.monotonic() >= deadline:
            break
        time.sleep(min(15.0, wait))
    if wait:  # 늦게 오는 오탐이 없는지 조금 더 본다
        time.sleep(min(30.0, wait))
        for a in actions:
            a.alert = None
        unexpected = match(actions, read_alerts(logs, began))
    return f"시험 시각: {began:%Y-%m-%d %H:%M} UTC, {rounds}회 반복\n\n{report(actions, unexpected)}"
