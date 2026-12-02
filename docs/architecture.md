# System Architecture

## High-Level Architecture

Cloud services produce audit logs. The logs are stored in Amazon S3 and then processed by the monitoring application.

```text
AWS CloudTrail
      |
      v
Amazon S3
      |
      v
Log Ingestion Service
      |
      v
Log Normalization
      |
      v
Detection Engine
      |
      +------------------+
      |                  |
      v                  v
DynamoDB             Alert Service
      |                  |
      v                  v
Web Dashboard       Email/SNS