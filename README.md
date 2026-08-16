# aws-network-egress-inspector

Audits a VPC for public exposure and unrestricted egress: route tables,
security groups, network ACLs and VPC endpoints. Works on a snapshot of
`aws ec2 describe-*` output, so it runs in CI or on a laptop without AWS
credentials, and can compare a snapshot against a baseline to show what got
more exposed since.

## Threat model

Two questions:

1. **What can the internet reach?** A subnet is public when its route table
   has a route to an internet gateway. Which route table that is depends on
   whether the subnet has an explicit association or silently falls back to
   the VPC main table. An instance is reachable when it has a public address,
   its subnet is public, and a security group lets traffic in. Each of those
   is usually set by a different person at a different time.
2. **Where can a compromised workload send data?** A private subnet with
   `0.0.0.0/0` to a NAT gateway can talk to any host on the internet. That is
   the exfiltration and command-and-control path. IPv6 through an
   egress-only gateway is the same thing and is easy to forget. Traffic to
   S3, STS and ECR that goes over NAT cannot be limited by an endpoint policy
   or by `aws:SourceVpce` conditions on the other side.

Drift mode answers a third question: **what changed for the worse since the
last reviewed snapshot?** A security group rule that was `203.0.113.0/24` last
week and is `0.0.0.0/0` today matters more than the same rule that has been
there for a year with an exception on file.

## What it checks

| ID       | Check | Severity |
|----------|-------|----------|
| NET001   | subnet is public through the VPC main route table (no explicit association) | medium |
| NET002   | private subnet sends all public IPv4 to NAT | low |
| NET003   | private subnet sends all public IPv6 to an egress-only gateway | low |
| NET004   | public IPv4 on an interface in a subnet with no IGW route | low |
| SG001    | egress allows all protocols to `0.0.0.0/0` or `::/0` | low |
| SG002    | SSH, RDP or WinRM open to the whole internet | high |
| SG003    | database/cache port open to the whole internet | high |
| SG004    | all protocols open to the whole internet | critical |
| SG005    | internet-open group (beyond 80/443) on an interface that is actually reachable | high |
| NACL001  | first-match evaluation allows all inbound from the internet | low |
| NACL002  | first-match evaluation allows all outbound to the internet | low |
| VPCE001  | route table with NAT egress has no S3 gateway endpoint | medium |
| VPCE002  | route table with NAT egress has no DynamoDB gateway endpoint | low |
| VPCE003  | VPC with NAT egress has no STS / ECR API / ECR DKR interface endpoint | low |
| VPCE004  | interface endpoint has private DNS disabled | low |
| VPCE005  | endpoint policy allows `*` to any principal without a condition | low (medium for S3) |
| DRIFT001 | subnet became public | high |
| DRIFT002 | security group ingress widened (addresses or ports) | low to high |
| DRIFT003 | security group egress widened | info to medium |
| DRIFT004 | new public address on an interface | medium, high if routed |
| DRIFT005 | network ACL allow entries widened | low/medium |
| DRIFT006 | private subnet gained NAT egress or lost a gateway endpoint | medium |

"The whole internet" is checked on the union of a group's rules, not rule by
rule: `0.0.0.0/1` plus `128.0.0.0/1` on port 3306 is reported the same as
`0.0.0.0/0`. A port range like `0-1024` from anywhere counts as SSH open.

## Usage

```
python3 -m venv .venv
.venv/bin/pip install -e '.[aws]'    # boto3 is only needed for collect

# take a snapshot (read-only ec2:Describe* calls)
egress-inspect collect --profile prod --region eu-west-1 -w snapshot.json
egress-inspect collect --region eu-west-1 --vpc-id vpc-0a1b2c3d4e5f60718 -w snapshot.json

# or from the CLI, one file per call, into a directory
for c in vpcs subnets route-tables security-groups network-acls vpc-endpoints \
         internet-gateways egress-only-internet-gateways nat-gateways network-interfaces; do
  aws ec2 describe-$c --output json > snap/$c.json
done

# findings
egress-inspect scan snapshot.json
egress-inspect scan snap/ --vpc vpc-0a1b2c3d4e5f60718 -o json

# how each subnet was classified and why
egress-inspect subnets snapshot.json

# what got more exposed since the baseline
egress-inspect drift --baseline baseline.json snapshot.json --fail-on high
```

`-o json` and `-o sarif` give the same findings in machine-readable form. SARIF
results carry `security-severity` so GitHub code scanning buckets them:

```yaml
- run: egress-inspect drift --baseline baselines/prod.json snapshot.json -o sarif > egress.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: egress.sarif
```

`--fail-on high` exits 3 when a finding at or above that level is left after
`--min-severity`. Load errors exit 2.
