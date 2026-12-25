# Incident Report: Port Scan and Unnecessary S3 Access in an AWS Lab

| | |
|---|---|
| **Author** | Poornima Patel |
| **Environment** | Personal AWS lab, `us-east-2` (Ohio) |
| **Dates** | December 24-25, 2026 (all times in UTC) |

## 1. Summary

I built a small AWS network with two servers, weakened one of them on purpose,
and then worked through the result as if it were a real incident. A scan from
the first server found five open ports on the second. FTP and Redis both allowed
access without a password, and a forgotten web server was exposing a backup file
that contained login details.

An alert I had set up reported the scan in under two minutes. Network logs
traced it to one server, which accounted for 997 of the 1,074 connection
attempts counted. A separate review of the account activity showed that the
servers' role could list S3 buckets, a permission neither server needed.

After the fixes, one port was open out of 65,535, the S3 request was denied, and
the alert still detected a scan that the firewall had blocked.

**Scope.** This was a planned exercise. The weaknesses were deliberate, every
scan stayed inside the lab, and the exposed credentials were fake. The internet
could not open a connection to either server at any stage. Account identifiers in
the screenshots have been covered.

## 2. Lab environment

| Component | Role in the lab |
|---|---|
| `lab-scanner` (EC2, `t3.micro`) | Runs Nmap and acts as the attacker |
| `lab-target` (EC2, `t3.micro`) | Runs the services being tested |
| VPC and subnet (`10.0.1.0/24`) | Keep the lab on its own network |
| Security groups | Control which connections each server accepts |
| VPC Flow Logs | Record a line for each network connection |
| CloudWatch and SNS | Count suspicious connections and email an alert |
| CloudTrail | Records activity in the AWS account |
| Session Manager | Gives access to the servers without opening an inbound port |
| Terraform | Builds, changes and removes the whole environment |

I used Terraform so that the environment could be rebuilt exactly and removed
when it was not in use. Because the servers were rebuilt several times, their
private addresses change between sections of this report.

## 3. Method

The work followed six steps:

1. **Baseline.** Build a secure version and scan it for comparison.
2. **Weaken.** Introduce five configuration mistakes.
3. **Scan and record.** Find the weaknesses with Nmap and capture the traffic.
4. **Detect.** Build an alert, test it, and tune it.
5. **Fix.** Remove each weakness.
6. **Verify.** Repeat the original tests against the fixed version.

### Baseline result

In the secure version, the target accepted web traffic on port 80 from the
scanner and nothing else. The scan confirmed this: one port was open and the
other 999 were filtered, meaning the firewall dropped the attempts without
replying.

![Baseline scan showing one open port](screenshots/01-baseline-scan.png)
*Figure 1. Baseline scan: port 80 open, 999 ports filtered.*

## 4. Timeline

| Time (UTC) | Event |
|---|---|
| Dec 24, 05:00 | Baseline scan: 1 open port, 999 filtered |
| Dec 24, 05:15 | Weakened target, default scan: 4 open ports |
| Dec 24, 05:16 | Full scan of all ports: 5 open ports |
| Dec 24, 05:21 | FTP and Redis confirmed to allow access without a password |
| Dec 24, 22:11 | Scan and FTP login attempt captured with tcpdump |
| Dec 25, 00:10:08 | 150 normal web requests sent to test for false alarms |
| Dec 25, 00:10:29 | Port scan started |
| Dec 25, 00:11 | First alert received: 1,074 attempts |
| Dec 25, 00:38 | Alert received after tuning: 997 attempts |
| Dec 25, 00:42:36 | S3 bucket list requested from `lab-target` |
| Dec 25, 00:54:57 | Scan of the fixed target started |
| Dec 25, 00:56 | Alert received for the blocked scan |
| Dec 25, 01:08 | Full scan completed: 1 open port |

## 5. Findings

Severity reflects how much access each weakness gave to someone already inside
the network, and if a password was needed.

| # | Finding | Port | Severity |
|---|---|---|---|
| 1 | Redis database with no password | 6379 | High |
| 2 | FTP server allows anonymous login | 21 | High |
| 3 | Backup file exposed by a forgotten web server | 8080 | High |
| 4 | FTP sends passwords in plain text | 21 | High |
| 5 | Firewall rule allows every TCP port | All | Medium |
| 6 | Server role can read every S3 bucket | n/a | Medium |

### 5.1 Redis database with no password (High)

A default Nmap scan checks the 1,000 most common ports. It found four open ports
and missed Redis entirely, because port 6379 is not on that list. I found it
only by scanning all 65,535 ports.

![Default scan showing four open ports](screenshots/02-default-scan.png)
*Figure 2. The default scan found ports 21, 22, 80 and 8080.*

![Full scan showing five open ports](screenshots/03-full-scan.png)
*Figure 3. The full scan also found Redis on port 6379.*

Redis version 6.2.20 returned its version, operating system and configuration
without asking for a password.

**Risk:** anyone who can reach the port could read, change or delete the data.
**Fix:** Redis was removed because nothing used it. Where it is needed, it should
require a password and accept connections only from the servers that use it.

### 5.2 FTP server allows anonymous login (High)

The FTP server (vsftpd 3.0.5) accepted a login with no account and listed its
contents.

![Nmap checks confirming access to FTP and Redis without a password](screenshots/04-no-password.png)
*Figure 4. Nmap confirmed that FTP and Redis both allowed access without a
password.*

**Risk:** anyone who can reach the port could read the shared files.
**Fix:** FTP was removed.

### 5.3 Backup file exposed by a forgotten web server (High)

Service detection identified port 8080 as Python's SimpleHTTPServer, a basic
tool intended for testing. It had directory listing enabled, so its front page
linked directly to `backup.txt`. I downloaded the file, which contained a user
name and password, with one request and no login.

![Service versions reported by Nmap](screenshots/05-service-versions.png)
*Figure 5. Programs and versions behind each open port.*

![Contents of the exposed backup file](screenshots/06-backup-file.png)
*Figure 6. The backup file and directory listing. The credentials are fake.*

**Risk:** exposed credentials can give an attacker access to other systems.
**Fix:** the web server and the file were removed. In a real incident, the
exposed password would also have to be changed.

### 5.4 FTP sends passwords in plain text (High)

I recorded an FTP login attempt and opened the capture in Wireshark. The
password was readable in the packet. The login itself was refused, but that
made no difference: the password had already crossed the network unencrypted.

![FTP password visible in Wireshark](screenshots/07-ftp-password.png)
*Figure 7. The test password, readable in the captured traffic.*

**Risk:** anyone able to capture the traffic could collect working credentials.
**Fix:** FTP was removed. SFTP is a suitable replacement because it encrypts both
the login and the files.

### 5.5 Firewall rule allows every TCP port (Medium)

The target's security group accepted connections from the scanner on all TCP
ports, although only port 80 was needed. This rule is what made the other
services reachable. It also made scanning faster. With no firewall in the way,
the target answered every attempt immediately, and a scan of all 65,535 ports
took 1.47 seconds.

**Risk:** any service started on the server, even by accident, becomes reachable.
**Fix:** the rule was limited to port 80.

### 5.6 Server role can read every S3 bucket (Medium)

Both servers used a role with the `AmazonS3ReadOnlyAccess` policy. Neither one
uses S3. Section 6.3 describes how I confirmed this and traced its use.

**Risk:** an attacker who gained control of a server could use its role to read
files stored elsewhere in the account.
**Fix:** the policy was removed from the role.

## 6. Investigation

### 6.1 What the scan looked like on the network

I recorded the traffic on the target with tcpdump and copied the capture to my
laptop through a Session Manager tunnel, which avoided opening a port. The
capture held 2,036 packets, and none were dropped.

Of these, 1,003 were connection requests (SYN) from a single address. That total
matches the activity exactly: two requests to check that the target was online,
1,000 from the scan, and one from the FTP login.

![Connection requests in Wireshark](screenshots/08-scan-traffic.png)
*Figure 8. One source trying many ports within milliseconds.*

Only six requests were accepted (SYN-ACK), and all of them were on ports 21, 22,
80 and 8080. These are the same four ports that Nmap reported.

![Accepted connections in Wireshark](screenshots/09-accepted-connections.png)
*Figure 9. The six accepted connections.*

Three features separated the scan from normal traffic: one source, a large
number of ports, and a speed no person could match. I based the alert on this
pattern.

### 6.2 Detecting the scan

The alert counts connection attempts that sent a request but never completed a
connection. It triggers at 100 or more in five minutes.

Before relying on it, I sent 150 normal web requests to check for false alarms,
and then ran the scan. The alert email arrived in under two minutes.

![Alert emails](screenshots/10-alert-emails.png)
*Figure 10. The alert emails from all three detected scans. Times are local
(UTC-5).*

The first alert gave this reason:

```
Threshold Crossed: 1 out of the last 3 datapoints [1074.0 (25/12/26 00:06:00)]
was greater than or equal to the threshold (100.0)
```

The number was not what I expected. The scan should have produced 997 attempts:
996 closed ports, plus one extra request to port 443 when Nmap checked that the
target was online. The alert reported 77 more than that.

I queried the flow logs to find the source of the difference.

![Flow log query results by source address](screenshots/11-log-query.png)
*Figure 11. Attempts by source. The scanner accounts for 997.*

The scanner, `10.0.1.171`, was responsible for exactly 997 attempts on 996
ports. The rest of the list was made up of internet addresses making a few
attempts each, which is typical of automated background scanning. The firewall
blocked these attempts, but the alert still counted them. None of the 150 normal
requests were counted.

This mattered because 77 attempts is close to the threshold of 100. A busier
period could have triggered the alert with no scan taking place. I changed the
rule to count only sources inside the network and ran the scan again. The second
alert reported exactly 997.

| Test | Expected | Result |
|---|---|---|
| 150 normal web requests | Not counted | 0 counted |
| Scan, original rule | Alert | Alert, 1,074 attempts |
| Scan, tuned rule | Alert, about 997 | Alert, 997 attempts |
| Scan blocked by the firewall | Alert | Alert, 5,111 attempts |

The final count is higher for two reasons. Nmap retries when it receives no
reply, and a second, full scan had started before the five-minute window closed.

### 6.3 Tracing the S3 request

To test the unnecessary permission, I asked AWS for a list of S3 buckets from
`lab-target`. The request succeeded. I then looked for it in CloudTrail, as an
analyst would after noticing unusual activity.

![S3 request allowed](screenshots/12-s3-allowed.png)
*Figure 12. The request succeeded, although the server had no need for S3.*

The `ListBuckets` record showed that the request was made with
`lab-session-manager-role`, not by a person's login, and it named the instance
responsible: `i-0a74423e4895087bb`, which was `lab-target`.

![CloudTrail record of the ListBuckets request](screenshots/13-cloudtrail.png)
*Figure 13. The CloudTrail record, showing the role and instance.*

That was enough to identify what was done, which role was used, and which server
it came from. The account had no buckets, so no data was exposed.

## 7. Fixes

| Problem | Action taken |
|---|---|
| Every TCP port open to the scanner | Limited the security group to port 80 |
| Redis, FTP and the old web server | Rebuilt the target without them |
| Unnecessary S3 access | Removed the policy from the role |

I replaced the target instead of removing each service by hand. Rebuilding from
a known configuration left less room for something to be overlooked.

## 8. Verification

I repeated the original tests against the fixed version.

| Check | Before | After |
|---|---|---|
| Open ports, all 65,535 scanned | 5 | 1 |
| Remaining ports | Closed (replied) | Filtered (no reply) |
| Full scan, default settings | 1.47 seconds | 58% complete after 10 minutes, then stopped |
| S3 bucket request | Allowed | Denied |
| Web page on port 80 | Working | Working |
| Scan alert | Working | Working |

I stopped the default full scan after 10 minutes and repeated it with faster
settings, which finished in 127.96 seconds. That time should not be compared
directly with the 1.47 seconds recorded earlier, because the settings were
different.

![Scans of the fixed target](screenshots/14-after-scan.png)
*Figure 14. After the fixes, only port 80 is open.*

![S3 request denied](screenshots/15-access-denied.png)
*Figure 15. The same S3 request, now denied.*

The alert also detected the blocked scan (the last email in Figure 10):

```
Threshold Crossed: 1 out of the last 3 datapoints [5111.0 (25/12/26 00:51:00)]
was greater than or equal to the threshold (100.0)
```

## 9. Limitations

- I did not test a slow scan. One that stays under 100 attempts in five minutes
  would not trigger the alert.
- The alert counts all internal sources together, so I used the logs to identify
  which server was responsible.
- After tuning, scans from the internet are blocked and logged but do not trigger
  an alert.
- I found the S3 request by searching CloudTrail by hand, not through an alert.

## 10. Lessons learned

1. **A default scan can give false confidence.** The first scan found four open
   ports and missed Redis, one of the most serious problems on the server. I now
   check which ports a scan covers before I trust the result.
2. **An alert has to be tested, not just built.** The first alert worked, but its
   count was 77 higher than I expected. Looking into that difference showed that
   internet traffic was being counted and could have caused a false alarm.
3. **Permissions matter as much as open ports.** Closing ports would not have
   stopped the server from listing S3 buckets. That access came from its role and
   had to be found and removed separately.

## Appendix A: Commands used

| Purpose | Command |
|---|---|
| Scan the 1,000 most common ports | `nmap TARGET` |
| Scan all ports | `nmap -p- TARGET` |
| Identify services | `nmap -sV -p 21,22,80,6379,8080 TARGET` |
| Check for access without a password | `nmap -p 21,6379 --script ftp-anon,redis-info TARGET` |
| Faster full scan | `nmap -p- --min-rate 1000 --max-retries 1 TARGET` |
| Capture traffic | `sudo tcpdump -nn src net 10.0.1.0/24 and dst net 10.0.1.0/24 -w /tmp/scan.pcap` |
| Test the S3 permission | `aws s3api list-buckets --region us-east-2` |

Wireshark filters:

```
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.syn == 1 && tcp.flags.ack == 1
ftp.request.command == "PASS"
```

## Appendix B: Flow log query

```
parse @message "* * * * * * * * * * * *" as src, dst, srcport, dstport, proto, pkts, t1, t2, result, flags, direction, logstatus
| filter flags = "2" and direction = "ingress"
| stats count(*) as knocks, count_distinct(dstport) as doors by src, dst
| sort knocks desc
```
