# AWS Threat Detection Lab
# Two EC2 instances in an isolated VPC: a scanner (Nmap) and a target.
# No inbound access from the internet. Session Manager is used for access.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

variable "region" {
  description = "AWS region to build in (must match the AWS project region)"
  type        = string
  default     = "us-east-2"
}

variable "alert_email" {
  description = "Email address that receives the scan alerts (set in terraform.tfvars)"
  type        = string

  validation {
    condition     = can(regex("^[^@ ]+@[^@ ]+[.][^@ ]+$", var.alert_email))
    error_message = "Enter a full email address, such as name@example.com."
  }
}

provider "aws" {
  region  = var.region
  profile = "terraform"
  default_tags {
    tags = { Project = "threat-detection-lab" }
  }
}

# Network

resource "aws_vpc" "lab" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "lab-vpc" }
}

resource "aws_subnet" "lab" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
  tags                    = { Name = "lab-subnet" }
}

# Outbound internet access for package installs and Session Manager
resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "lab-gateway" }
}

resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = { Name = "lab-routes" }
}

resource "aws_route_table_association" "lab" {
  subnet_id      = aws_subnet.lab.id
  route_table_id = aws_route_table.lab.id
}

# Security groups

# Scanner: outbound only
resource "aws_security_group" "scanner" {
  name        = "lab-scanner"
  description = "Scanner: no inbound traffic"
  vpc_id      = aws_vpc.lab.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Target: inbound from the scanner on port 80 only
resource "aws_security_group" "target" {
  name        = "lab-target"
  description = "Target: traffic from the scanner only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description     = "Web from scanner"
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.scanner.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# IAM role for Session manager access

resource "aws_iam_role" "lab" {
  name = "lab-session-manager-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "lab" {
  role       = aws_iam_role.lab.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "lab" {
  name = "lab-session-manager-profile"
  role = aws_iam_role.lab.name
}

# EC2 instances

# Latest Amazon Linux 2023 AMI
data "aws_ssm_parameter" "linux" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "scanner" {
  ami                    = data.aws_ssm_parameter.linux.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.lab.id
  vpc_security_group_ids = [aws_security_group.scanner.id]
  iam_instance_profile   = aws_iam_instance_profile.lab.name

  user_data = <<-EOF
    #!/bin/bash
    dnf install -y nmap
  EOF

  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }

  depends_on = [aws_route_table_association.lab, aws_iam_role_policy_attachment.lab]
  tags       = { Name = "lab-scanner" }
}

resource "aws_instance" "target" {
  ami                    = data.aws_ssm_parameter.linux.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.lab.id
  vpc_security_group_ids = [aws_security_group.target.id]
  iam_instance_profile   = aws_iam_instance_profile.lab.name

  user_data = <<-EOF
    #!/bin/bash
    dnf install -y httpd tcpdump
    echo "Hello from the lab target" > /var/www/html/index.html
    systemctl enable --now httpd
  EOF

  # Replace the instance when user_data changes
  user_data_replace_on_change = true

  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }

  depends_on = [aws_route_table_association.lab, aws_iam_role_policy_attachment.lab]
  tags       = { Name = "lab-target" }
}

# Scan detection: flow logs > metric filter > alarm > email

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/lab/flow-logs"
  retention_in_days = 1
}

# Allows VPC Flow Logs to write to this log group only
resource "aws_iam_role" "flow" {
  name = "lab-flow-logs-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "flow" {
  name = "write-flow-logs"
  role = aws_iam_role.flow.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.flow.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups", "logs:DescribeLogStreams"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_flow_log" "lab" {
  vpc_id                   = aws_vpc.lab.id
  traffic_type             = "ALL"
  iam_role_arn             = aws_iam_role.flow.arn
  log_destination          = aws_cloudwatch_log_group.flow.arn
  max_aggregation_interval = 60
  log_format               = "$${srcaddr} $${dstaddr} $${srcport} $${dstport} $${protocol} $${packets} $${start} $${end} $${action} $${tcp-flags} $${flow-direction} $${log-status}"

  depends_on = [aws_iam_role_policy.flow]
}

# Counts SYN-only attempts (tcp_flags=2) from inside the VPC.
# Internet sources are excluded: constant background scanning, blocked by the firewall.
resource "aws_cloudwatch_log_metric_filter" "knocks" {
  name           = "lab-unanswered-knocks"
  log_group_name = aws_cloudwatch_log_group.flow.name
  pattern        = "[srcaddr=\"10.0.*\", dstaddr, srcport, dstport, protocol, packets, start, end, action, tcp_flags=2, flow_direction=ingress, log_status]"

  metric_transformation {
    name          = "UnansweredKnocks"
    namespace     = "ThreatDetectionLab"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_sns_topic" "alerts" {
  name = "lab-scan-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Triggers at 100+ SYN-only attempts in 5 minutes.
# Three periods are evaluated to allow for flow log delivery delay.
resource "aws_cloudwatch_metric_alarm" "scan" {
  alarm_name          = "lab-possible-port-scan"
  alarm_description   = "Possible port scan: 100 or more unanswered connection attempts in five minutes."
  namespace           = "ThreatDetectionLab"
  metric_name         = "UnansweredKnocks"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 100
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# Outputs

output "scanner_private_ip" {
  description = "Private IP of the scanner"
  value       = aws_instance.scanner.private_ip
}

output "target_private_ip" {
  description = "Private IP of the target"
  value       = aws_instance.target.private_ip
}