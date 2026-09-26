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

## Example

```
$ egress-inspect scan tests/fixtures/realistic/vpc-prod.json --min-severity medium
SEVERITY  RULE     RESOURCE                  VPC                    DETAIL
critical  SG004    sg-0deb000000000deb0      vpc-0a1b2c3d4e5f60718  sg-0deb000000000deb0 (debug-ipv6) all protocols from ::/0
high      SG002    sg-0b5700000000000b5      vpc-0a1b2c3d4e5f60718  sg-0b5700000000000b5 (prod-bastion) ssh/22 from 0.0.0.0/0
high      SG003    sg-0e1e000000000001e      vpc-0a1b2c3d4e5f60718  sg-0e1e000000000001e (legacy-reporting) mysql/3306 from 0.0.0.0/0
high      SG005    sg-0b5700000000000b5      vpc-0a1b2c3d4e5f60718  sg-0b5700000000000b5 (prod-bastion) on eni-0b5700000000000b1 (34.240.12.7) in subnet-0a10000000000001a: tcp/22
high      SG005    sg-0deb000000000deb0      vpc-0a1b2c3d4e5f60718  sg-0deb000000000deb0 (debug-ipv6) on eni-0deb00000000000b1 (2a05:d018:1c4:5601:4a1f:9e2b:77c0:1d3e) in subnet-0a10000000000001b: all
medium    NET001   subnet-0a40000000000004a  vpc-0a1b2c3d4e5f60718  subnet-0a40000000000004a (prod-tools-a) uses main route table rtb-0m00000000000000a: 0.0.0.0/0 -> igw-0f3e2d1c0b9a87654
medium    VPCE001  rtb-0b00000000000000b     vpc-0a1b2c3d4e5f60718  no s3 gateway endpoint on rtb-0b00000000000000b, used by subnet-0a20000000000002b
medium    VPCE001  rtb-0e00000000000000a     vpc-0a1b2c3d4e5f60718  no s3 gateway endpoint on rtb-0e00000000000000a, used by subnet-0a50000000000005a
medium    VPCE005  vpce-0s3000000000000a1    vpc-0a1b2c3d4e5f60718  s3 gateway endpoint vpce-0s3000000000000a1 policy allows * to any principal
```

```
$ egress-inspect drift --baseline tests/fixtures/realistic/vpc-prod-baseline.json tests/fixtures/realistic/vpc-prod.json
SEVERITY  RULE      RESOURCE                  VPC                    DETAIL
high      DRIFT001  subnet-0a40000000000004a  vpc-0a1b2c3d4e5f60718  subnet-0a40000000000004a (prod-tools-a) now routes to igw-0f3e2d1c0b9a87654 via rtb-0m00000000000000a (main table), was isolated
high      DRIFT002  sg-0b5700000000000b5      vpc-0a1b2c3d4e5f60718  sg-0b5700000000000b5 (prod-bastion) tcp/22 now 0.0.0.0/0, was 203.0.113.0/24 (+~2^32 addresses)
...
medium    DRIFT006  subnet-0a20000000000002b  vpc-0a1b2c3d4e5f60718  subnet-0a20000000000002b (prod-app-b) lost s3 gateway endpoint, s3 traffic now goes through NAT
```

The fixture is one VPC with public, app, data, tools, batch and shared-services
subnets across three AZs. `tests/fixtures/<area>/bad.json` and `good.json` are
small snapshots that trigger, and do not trigger, each check.

## Design notes

- Offline first. A snapshot is plain `describe-*` output, either merged into
  one object (what `collect` writes) or one file per call in a directory. Only
  top-level keys are read, so extra fields from newer CLI versions are fine.
- Route evaluation follows AWS: explicit association first, otherwise the main
  table; longest prefix wins; blackhole routes are ignored. For each target
  (IGW, NAT, egress-only, TGW, ...) the tool works out which addresses it
  actually receives, so `0.0.0.0/0 -> nat` next to two `/1` routes to a
  transit gateway does not count as NAT egress, and two `/1` routes to NAT do.
- "Unrestricted" egress means every public address of that IP version goes to
  the NAT or egress-only gateway, apart from ranges routed `local`. A NAT route
  for one vendor range is an allow list, not a finding.
- All address logic uses `ipaddress` set arithmetic (collapse, subtract,
  intersect) with IPv4 and IPv6 kept apart. `is_private` is not used on
  networks: before Python 3.13 it only looked at the first and last address,
  so `0.0.0.0/0` counted as private.
- Security group widening is computed per protocol over port segments: the
  port space is cut at every rule boundary, and for each segment the old
  address set is subtracted from the new one. Whatever is left is new
  exposure. Narrowing never produces a finding, so `drift` run the other way
  round is quiet.
- `boto3` is imported only inside `collect`. Scanning has no dependencies
  outside the standard library.

## Limitations

- Snapshot only. Nothing here sends packets; a finding is about configuration,
  and the real path can be blocked by things not in the snapshot (AWS Network
  Firewall rules behind a gateway load balancer endpoint, host firewalls,
  service-side policies).
- Security group rules that reference other groups or managed prefix lists
  are skipped, because their addresses are not in the snapshot. A group that
  is only open through a prefix list containing `0.0.0.0/0` is missed.
- NACL checks only look at entries for all protocols. An ACL that allows every
  TCP and UDP port separately is not reported as "allow all".
- Egress through a transit gateway, VPN, peering or an appliance is classified
  (`private-tgw`, `private-instance`, ...) but not followed into the other
  VPC or account. A centralised egress VPC needs its own snapshot.
- Interface endpoints are checked per VPC, not per AZ. An endpoint in one AZ
  still serves the others, at cross-AZ cost.
- Endpoint policies are read, not evaluated. Anything other than an
  unconditioned `Allow *` to `*` is treated as restricted, even if it is
  effectively open.
- Drift on NACLs ignores entry order, so moving a deny below an allow is not
  reported. Drift is by resource ID: a security group deleted and recreated
  with the same rules shows up as a new group.
- Single region per snapshot.
