# aws-network-egress-inspector

Audits a VPC for public exposure and unrestricted egress: route tables,
security groups, network ACLs and VPC endpoints. Works on a snapshot of
`aws ec2 describe-*` output, so it runs in CI or on a laptop without AWS
credentials, and can compare a snapshot against a baseline to show what got
more exposed since.
