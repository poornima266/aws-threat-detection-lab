# AWS Threat Detection Lab

I built a small AWS network with Terraform, weakened one of its servers on
purpose, and then worked through the result as a security incident. The project
follows the full cycle: scanning the server, detecting the scan, tracing its
source, fixing the weaknesses and confirming that the fixes worked.

The full write-up, with evidence, is in the [incident report](REPORT.md).

## Results

| | Before | After |
|---|---|---|
| Open ports (all 65,535 scanned) | 5 | 1 |
| S3 bucket request from the server | Allowed | Denied |
| Port scan alert | Working | Working, including for blocked scans |

- The first alert email arrived in under two minutes.
- The default Nmap scan missed a Redis database with no password. A full scan
  found it.
- The first alert counted 1,074 connection attempts, but I expected 997. The
  flow logs pointed to background scanning from the internet. After I tuned the
  rule, the next alert reported exactly 997.
- CloudTrail records traced an S3 request to one server and the role it used.

![Scans of the secured server](screenshots/14-after-scan.png)
*After the fixes, only port 80 is open.*

## Design

The lab has two EC2 servers on a private network: one runs Nmap, and the other
runs the services being tested. Neither accepts connections from the internet. I
used Session Manager for access, which avoided opening an inbound port.

VPC Flow Logs record each connection. CloudWatch counts the attempts that never
complete, and an alarm sends an email through SNS when there are 100 or more in
five minutes.

## Tools

AWS (EC2, VPC, IAM, S3, CloudWatch, CloudTrail, SNS, Systems Manager), Terraform, Nmap, Wireshark, PowerShell, tcpdump, Linux

## Repository contents

| File | Contents |
|---|---|
| `main.tf` | The secured version of the lab |
| `main-weak.txt` | The deliberately insecure version, kept for comparison |
| `REPORT.md` | The incident report |
| `screenshots/` | Evidence used in the report |

All scanning took place inside my own AWS account, and the credentials shown in
the screenshots are fake.
