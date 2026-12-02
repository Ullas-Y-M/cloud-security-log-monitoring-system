# System Requirements

## Functional Requirements

The system shall:

1. Accept security log events.
2. Store security events.
3. Normalize events into a common format.
4. Detect repeated failed login attempts.
5. Detect privileged account activity.
6. Detect unusual login locations.
7. Generate alerts for suspicious activity.
8. Display security events on a dashboard.
9. Display generated alerts on a dashboard.
10. Import AWS CloudTrail logs.
11. Send notifications for high-severity alerts.
12. Maintain a record of processed log files.

## Non-Functional Requirements

The system should:

- Be easy to deploy.
- Use secure authentication.
- Protect cloud credentials.
- Support cloud-based storage.
- Be modular and maintainable.
- Provide clear error messages.
- Avoid duplicate log processing.
- Support future cloud providers.
- Record important system actions.
- Be suitable for an academic demonstration.

## Users

### Security Administrator

Can:

- View security events.
- View generated alerts.
- Review alert severity.
- Mark alerts as acknowledged or resolved.

### System Administrator

Can:

- Configure cloud log sources.
- Configure detection rules.
- Manage application settings.
- Review system health.

## Initial Detection Rules

- Five or more failed logins from one IP address within five minutes.
- Activity from a root or administrator account.
- Login from an unknown region.
- CloudTrail being disabled.
- Public access being granted to a cloud resource.