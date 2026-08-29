"""Severity, finding and the rule catalogue."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(str(s) for s in cls)
            raise ValueError(f"unknown severity {value!r} (want one of {names})") from None


@dataclass(frozen=True)
class RuleInfo:
    id: str
    title: str
    severity: Severity
    description: str


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    resource: str
    vpc_id: str
    detail: str
    # extra machine-readable context (subnet ids, ports, cidrs); kept out of the table
    context: dict = field(default_factory=dict)

    @property
    def title(self) -> str:
        return RULES[self.rule_id].title

    def key(self) -> tuple:
        return (self.rule_id, self.resource, self.detail)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = str(self.severity)
        d["title"] = self.title
        return d


_rules = [
    RuleInfo(
        "NET001",
        "subnet is public through the main route table",
        Severity.MEDIUM,
        "The subnet has no explicit route table association, so it uses the VPC main route "
        "table, and that table sends 0.0.0.0/0 or ::/0 to an internet gateway. Every new subnet "
        "created in this VPC will be public too unless someone remembers to associate it.",
    ),
    RuleInfo(
        "NET002",
        "private subnet has unrestricted IPv4 egress through NAT",
        Severity.LOW,
        "The subnet has no internet gateway route but sends 0.0.0.0/0 to a NAT gateway or NAT "
        "instance. Anything running there can reach any host on the internet, which is the "
        "usual exfiltration and command-and-control path.",
    ),
    RuleInfo(
        "NET003",
        "private subnet has unrestricted IPv6 egress",
        Severity.LOW,
        "The subnet sends ::/0 to an egress-only internet gateway. Outbound IPv6 is as open as "
        "NAT, and is often forgotten when egress is filtered on IPv4 only.",
    ),
    RuleInfo(
        "NET004",
        "network interface with a public IP in a subnet without an internet gateway route",
        Severity.LOW,
        "The address is not reachable today, but it becomes reachable the moment someone adds "
        "an internet gateway route to the subnet's route table.",
    ),
    RuleInfo(
        "SG001",
        "security group allows all egress to the internet",
        Severity.LOW,
        "An egress rule allows all protocols and ports to 0.0.0.0/0 or ::/0. This is the AWS "
        "default for new groups.",
    ),
    RuleInfo(
        "SG002",
        "security group allows admin ports from the internet",
        Severity.HIGH,
        "SSH, RDP or WinRM is open to the whole IPv4 or IPv6 internet.",
    ),
    RuleInfo(
        "SG003",
        "security group allows database ports from the internet",
        Severity.HIGH,
        "A database or cache port (MySQL, PostgreSQL, MSSQL, Oracle, Redis, MongoDB, "
        "Elasticsearch, Redshift, Memcached, Cassandra) is open to the whole internet.",
    ),
    RuleInfo(
        "SG004",
        "security group allows all traffic from the internet",
        Severity.CRITICAL,
        "An ingress rule (or a set of rules) allows every protocol and port from the whole "
        "IPv4 or IPv6 internet.",
    ),
    RuleInfo(
        "SG005",
        "internet-open security group on a reachable public interface",
        Severity.HIGH,
        "The group allows non-web ports from the internet and is attached to a network "
        "interface that has a public address in a subnet routed to an internet gateway. "
        "Unlike SG002-SG004 this is an actual exposure, not just a risky rule.",
    ),
    RuleInfo(
        "NACL001",
        "network ACL allows all inbound traffic",
        Severity.LOW,
        "First-match evaluation of the inbound entries allows every protocol from the whole "
        "internet. This is what the default network ACL does.",
    ),
    RuleInfo(
        "NACL002",
        "network ACL allows all outbound traffic",
        Severity.LOW,
        "First-match evaluation of the outbound entries allows every protocol to the whole "
        "internet.",
    ),
    RuleInfo(
        "VPCE001",
        "private subnets reach S3 through NAT, no gateway endpoint",
        Severity.MEDIUM,
        "The route table sends internet traffic to NAT and has no S3 gateway endpoint. S3 "
        "traffic leaves through NAT, costs NAT processing, and cannot be restricted with an "
        "endpoint policy or aws:SourceVpce conditions.",
    ),
    RuleInfo(
        "VPCE002",
        "private subnets reach DynamoDB through NAT, no gateway endpoint",
        Severity.LOW,
        "The route table sends internet traffic to NAT and has no DynamoDB gateway endpoint.",
    ),
    RuleInfo(
        "VPCE003",
        "no interface endpoint for a service private workloads call",
        Severity.LOW,
        "The VPC has private subnets with NAT egress but no interface endpoint for STS or ECR. "
        "Credential and image pulls go over the internet path.",
    ),
    RuleInfo(
        "VPCE004",
        "interface endpoint has private DNS disabled",
        Severity.LOW,
        "The endpoint exists, but the regional service hostname still resolves to public "
        "addresses, so SDKs and the container runtime keep using NAT unless configured with "
        "the endpoint's own DNS name.",
    ),
    RuleInfo(
        "VPCE005",
        "endpoint policy allows full access",
        Severity.LOW,
        "The endpoint policy allows any principal to perform any action on any resource with "
        "no condition. For S3 this means the endpoint can be used to copy data to buckets in "
        "other accounts.",
    ),
    RuleInfo(
        "DRIFT001",
        "subnet became public",
        Severity.HIGH,
        "The subnet was private (or did not exist) in the baseline and now routes to an "
        "internet gateway.",
    ),
    RuleInfo(
        "DRIFT002",
        "security group ingress widened",
        Severity.MEDIUM,
        "Ingress now allows addresses or ports that no baseline rule of the same group allowed.",
    ),
    RuleInfo(
        "DRIFT003",
        "security group egress widened",
        Severity.LOW,
        "Egress now allows addresses or ports that no baseline rule of the same group allowed.",
    ),
    RuleInfo(
        "DRIFT004",
        "new public IP on a network interface",
        Severity.MEDIUM,
        "The interface had no public address in the baseline (or did not exist) and has one now.",
    ),
    RuleInfo(
        "DRIFT005",
        "network ACL allow rules widened",
        Severity.LOW,
        "An allow entry now covers addresses or ports that no baseline allow entry in the same "
        "direction covered. Entry order is not compared.",
    ),
    RuleInfo(
        "DRIFT006",
        "private subnet egress path changed",
        Severity.MEDIUM,
        "A private subnet gained a default route to NAT or lost a gateway endpoint it had in "
        "the baseline, so more traffic now leaves through NAT.",
    ),
]

RULES: dict[str, RuleInfo] = {r.id: r for r in _rules}
