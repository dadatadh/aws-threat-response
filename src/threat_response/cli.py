"""명령줄 도구.

  python -m threat_response demo              # AWS 없이 가상 공격 이벤트로 실행
  python -m threat_response history --days 30 # 내 계정의 과거 이벤트를 규칙으로 검사 (읽기 전용)
  python -m threat_response simulate          # 시험용 자원으로 공격을 흉내 내 탐지율 측정
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from threat_response.message import kst
from threat_response.rules import Alert, detect

DEMO = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "attack_events.json"


def show(events: list[dict]) -> list[Alert]:
    alerts = [a for e in events for a in detect(e)]
    for a in alerts:
        print(f"{kst(a.time)} [{a.severity}] {a.rule_id} {a.title} | {a.detail} | 행위자 {a.actor}")
    seen = Counter(e.get("detail", e).get("eventName", "?") for e in events)
    print("\n검사한 이벤트: " + (", ".join(f"{name} {n}" for name, n in seen.most_common()) or "없음"))
    counts = Counter(a.rule_id for a in alerts)
    summary = ", ".join(f"{rule} {n}건" for rule, n in sorted(counts.items())) or "없음"
    print(f"이벤트 {len(events)}건 검사 → 경보 {len(alerts)}건 ({summary})")
    return alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threat_response")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="가상 공격 이벤트로 실행")
    hist = sub.add_parser("history", help="내 계정의 CloudTrail 이벤트 기록을 검사")
    hist.add_argument("--days", type=int, default=30, choices=range(1, 91), metavar="1-90")
    hist.add_argument("--regions", nargs="+", default=["us-east-1", "ap-northeast-2"],
                      help="IAM 이벤트는 us-east-1 에 기록되므로 함께 본다. 로그인은 로그인 리전도 자동으로 조회한다")
    sim = sub.add_parser("simulate", help="시험용 자원으로 공격을 흉내 내 탐지율과 시간을 잰다")
    sim.add_argument("--rounds", type=int, default=5, choices=range(1, 11), metavar="1-10")
    sim.add_argument("--cleanup", action="store_true", help="시험용 자원만 지우고 끝낸다")
    args = parser.parse_args(argv)

    if args.cmd == "demo":
        show(json.loads(DEMO.read_text(encoding="utf-8")))
        return 0

    import boto3  # demo 는 boto3 없이도 돌게 한다

    if args.cmd == "simulate":
        from threat_response.simulate import Lab, run
        if args.cleanup:
            Lab(boto3.Session()).cleanup()
            print("시험용 자원을 모두 지웠습니다.")
            return 0
        print(f"threat-sim 으로 시작하는 시험용 자원에만 공격을 {args.rounds}회 흉내 냅니다.")
        print(f"경보 메일이 {args.rounds * 6 + 1}통쯤 옵니다.")
        if input("시작하려면 yes 입력: ").strip() != "yes":
            print("취소했습니다.")
            return 1
        print("\n" + run(boto3.Session(), args.rounds))
        return 0

    from threat_response.history import fetch
    print("CloudTrail 이벤트 기록을 조회합니다. 1분쯤 걸립니다.")
    show(fetch(boto3.Session(), args.regions, args.days))
    return 0
