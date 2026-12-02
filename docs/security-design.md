# Security Design

## Security Principles

- Use least-privilege IAM permissions.
- Never store cloud credentials in source code.
- Store secrets in environment variables or AWS Secrets Manager.
- Exclude `.env` and AWS credential files from Git.
- Validate all incoming log data.
- Restrict dashboard access.
- Use HTTPS in deployment.
- Record important administrative actions.
- Apply log retention policies.
- Separate development and production resources.

## Planned AWS Permissions

The application may require:

- `s3:ListBucket`
- `s3:GetObject`
- `dynamodb:PutItem`
- `dynamodb:Query`
- `sns:Publish`
- `cloudwatch:PutMetricData`

Permissions will be limited to the specific resources required by the application.