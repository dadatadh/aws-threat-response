"""탐지 규칙 (DET-01 ~ DET-05).

규칙은 CloudTrail 이벤트(dict) 하나를 받아 경보(Alert) 목록을 돌려주는 순수 함수다.
AWS 에 접속하지 않으므로 파일로 저장한 이벤트로도 테스트할 수 있다.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass
from urllib.parse import unquote

ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"

# 인터넷 전체에 열리면 바로 공격 대상이 되는 포트 (P1 의 NET-01 과 같은 기준)
RISKY_PORTS = {22: "SSH", 23: "Telnet", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
               5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str       # CRITICAL / HIGH / MEDIUM
    title: str
    detail: str
    mitre: str          # MITRE ATT&CK v19 기법 번호
    time: str           # 이벤트 발생 시각 (UTC)
    actor: str
    source_ip: str
    region: str
    event_name: str
    event_id: str

    def to_dict(self) -> dict:
        return asdict(self)


def actor_of(event: dict) -> str:
    """행위자를 계정 번호 없이 표시한다."""
    identity = event.get("userIdentity") or {}
    if identity.get("type") == "Root":
        return "root"
    if identity.get("userName"):
        return identity["userName"]
    arn = identity.get("arn") or ""
    if "/" in arn:
        return arn.split("/", 1)[1]
    return identity.get("invokedBy") or identity.get("type") or "unknown"


def _denied(event: dict) -> bool:
    return bool(event.get("errorCode"))


def _alert(event: dict, rule_id: str, severity: str, title: str, detail: str, mitre: str) -> Alert:
    if _denied(event):  # 막힌 시도도 침해 징후이므로 버리지 않고 심각도만 낮춘다
        severity = "MEDIUM"
        detail = f"{detail} - 시도했으나 실패({event['errorCode']})"
    return Alert(rule_id, severity, title, detail, mitre, event.get("eventTime", ""), actor_of(event),
                 event.get("sourceIPAddress", ""), event.get("awsRegion", ""), event.get("eventName", ""),
                 event.get("eventID", ""))


def root_console_login(event: dict) -> list[Alert]:
    """DET-01: 루트 콘솔 로그인. 루트는 비상용이므로 로그인 자체가 확인 대상이다."""
    if event.get("eventName") != "ConsoleLogin" or (event.get("userIdentity") or {}).get("type") != "Root":
        return []
    if (event.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
        return [_alert(event, "DET-01", "MEDIUM", "루트 콘솔 로그인", "로그인 실패 - 비밀번호 추측 시도인지 확인", "T1078.004")]
    mfa = (event.get("additionalEventData") or {}).get("MFAUsed")
    if mfa == "Yes":
        return [_alert(event, "DET-01", "HIGH", "루트 콘솔 로그인", "MFA 사용", "T1078.004")]
    return [_alert(event, "DET-01", "CRITICAL", "루트 콘솔 로그인", "MFA 없이 로그인", "T1078.004")]


def access_key_created(event: dict) -> list[Alert]:
    """DET-02: 액세스 키 생성. 공격자가 계속 드나들 통로를 만드는 대표적인 방법이다."""
    if event.get("eventName") != "CreateAccessKey":
        return []
    actor = actor_of(event)
    created = (event.get("responseElements") or {}).get("accessKey") or {}
    target = (event.get("requestParameters") or {}).get("userName") or created.get("userName") or actor
    if target == "root":
        return [_alert(event, "DET-02", "CRITICAL", "액세스 키 생성", "루트 계정의 액세스 키", "T1098.001")]
    if target != actor:
        return [_alert(event, "DET-02", "HIGH", "액세스 키 생성", f"다른 사용자({target})의 키를 생성", "T1098.001")]
    return [_alert(event, "DET-02", "MEDIUM", "액세스 키 생성", "본인 키를 생성", "T1098.001")]


def _policy_document(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    for text in (raw or "", unquote(raw or "")):
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        return doc if isinstance(doc, dict) else {}
    return {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def is_admin_document(raw) -> bool:
    """정책 문서가 '모든 자원에 모든 작업 허용'인지."""
    for st in _as_list(_policy_document(raw).get("Statement", [])):
        if (st.get("Effect") == "Allow" and not st.get("Condition")
                and any(a in ("*", "*:*") for a in _as_list(st.get("Action", [])))
                and "*" in _as_list(st.get("Resource", []))):
            return True
    return False


def admin_granted(event: dict) -> list[Alert]:
    """DET-03: 관리자 권한 부여. 관리형 정책 연결뿐 아니라 직접 작성한 정책도 본다."""
    name = event.get("eventName", "")
    params = event.get("requestParameters") or {}
    target = params.get("userName") or params.get("groupName") or params.get("roleName") or params.get("policyName", "")
    if name in ("AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy"):
        if params.get("policyArn") != ADMIN_POLICY:
            return []
        how = "AdministratorAccess 연결"
    elif name in ("PutUserPolicy", "PutGroupPolicy", "PutRolePolicy", "CreatePolicy", "CreatePolicyVersion"):
        if not is_admin_document(params.get("policyDocument")):
            return []
        how = "모든 작업을 허용하는 정책 작성"
        target = target or (params.get("policyArn") or "").rsplit("/", 1)[-1]
    else:
        return []
    return [_alert(event, "DET-03", "CRITICAL", "관리자 권한 부여", f"{target}: {how}", "T1098.003")]


def trail_tampered(event: dict) -> list[Alert]:
    """DET-04: CloudTrail 중지·삭제·범위 축소. 흔적을 지우는 행동이라 막힌 시도도 중요하다."""
    if event.get("eventSource") != "cloudtrail.amazonaws.com":
        return []
    name = event.get("eventName", "")
    params = event.get("requestParameters") or {}
    trail = str(params.get("name") or params.get("trailName") or "알 수 없음").rsplit("/", 1)[-1]
    if name in ("StopLogging", "DeleteTrail"):
        how = {"StopLogging": "기록 중지", "DeleteTrail": "트레일 삭제"}[name]
        return [_alert(event, "DET-04", "CRITICAL", "감사 로그 훼손", f"{trail}: {how}", "T1685.002")]
    if name == "UpdateTrail" and params.get("isMultiRegionTrail") is False:
        return [_alert(event, "DET-04", "HIGH", "감사 로그 훼손", f"{trail}: 전체 리전 기록 해제", "T1685.002")]
    if name == "PutEventSelectors":
        return [_alert(event, "DET-04", "MEDIUM", "감사 로그 훼손", f"{trail}: 기록 범위 변경 - 의도한 변경인지 확인", "T1685.002")]
    return []


def _is_anywhere(cidr: str) -> bool:
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return False


def _exposed_ports(perm: dict) -> str:
    if str(perm.get("ipProtocol")) == "-1":
        return "모든 포트"
    if str(perm.get("ipProtocol")).lower() not in ("tcp", "6"):
        return ""
    low, high = perm.get("fromPort"), perm.get("toPort")
    if low is None or high is None:
        return ""
    hit = [f"{p}({n})" for p, n in RISKY_PORTS.items() if int(low) <= p <= int(high)]
    return f"{low}-{high} (위험 포트 {len(hit)}개 포함)" if len(hit) > 3 else ", ".join(hit)


def port_opened_to_world(event: dict) -> list[Alert]:
    """DET-05: 보안그룹의 위험 포트를 인터넷 전체(0.0.0.0/0, ::/0)에 개방."""
    if event.get("eventName") != "AuthorizeSecurityGroupIngress":
        return []
    params = event.get("requestParameters") or {}
    group = params.get("groupId") or params.get("groupName") or "알 수 없음"
    out = []
    for perm in (params.get("ipPermissions") or {}).get("items", []):
        cidrs = [r.get("cidrIp", "") for r in (perm.get("ipRanges") or {}).get("items", [])]
        cidrs += [r.get("cidrIpv6", "") for r in (perm.get("ipv6Ranges") or {}).get("items", [])]
        world = [c for c in cidrs if _is_anywhere(c)]
        ports = _exposed_ports(perm)
        if world and ports:
            out.append(_alert(event, "DET-05", "CRITICAL", "포트 전체 개방",
                              f"{group}: {ports} 를 {', '.join(world)} 에 개방", "T1686.001"))
    return out


RULES = (root_console_login, access_key_created, admin_granted, trail_tampered, port_opened_to_world)


def detect(event: dict) -> list[Alert]:
    """이벤트 하나를 모든 규칙으로 검사한다. EventBridge 로 받은 이벤트(detail 로 감싼 형태)도 받는다."""
    event = event.get("detail", event)
    return [alert for rule in RULES for alert in rule(event)]
