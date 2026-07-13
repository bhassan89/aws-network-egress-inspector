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
