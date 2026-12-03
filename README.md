# Honeypot Ai — Graduation Project 

This repository is for **Honeypot Dashboard and Usability Proposal**, a Graduation Project 1 (GP1) project. We propose a web dashboard that helps authorized students and administrators manage and monitor one existing honeypot in a controlled laboratory.

## Project Status

The project is in the design phase. The GP1 report documents the proposed architecture, use cases, interface mockups, and validation plan. This repository currently contains project information. Source code and test results are pending.

## Proposed Features

- Check the selected honeypot’s service status and show when it was last verified.
- Allow administrators to start or stop the service and validate supported configuration changes.
- Search recorded events by time, source address, and service.
- Review notification delivery and export activity summaries tied to recorded events.
- Optionally explain selected events or draft summaries for operator review.

## Proposed Technology

| Component | Technology |
| --- | --- |
| Web interface | React and Tailwind CSS |
| Backend API | Python and FastAPI |
| Local event storage | SQLite |
| Honeypot | One existing engine, with Cowrie and OpenCanary under consideration |

## Planned Validation

Unit and integration tests will cover configuration validation, event collection and filtering, notification status, and report accuracy. A separate usability evaluation will compare routine tasks in the dashboard and terminal using task completion, elapsed time, errors, and participant feedback.
