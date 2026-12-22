# DotDecoy — Honeypot Dashboard

Designed as a graduation project, DotDecoy is a prototype for managing and monitoring OpenCanary within a controlled lab. It tracks incoming events and visualizes them on a local dashboard.

## Prototype

The Windows prototype is in [DotDecoy-Prototype](DotDecoy-Prototype/). It uses OpenCanary to run decoy services and collect events in a controlled lab.

## How it works

```text
Setup wizard
  |
  v
OpenCanary services
|
v
opencanary.log -> Collector -> SQLite -> FastAPI -> Dashboard
```

## Features

- **Setup wizard:** Choose decoy services and listening settings.
- **Monitoring:** Review service status, events, sources, risk scores and honeytoken activity.
- **Blocking:** Preview a proposed firewall command; it is not executed (dry run).

## Getting started

**Environment:** Windows with Python 3.12. OpenCanary runs directly on Windows; Docker and WSL are not required.

1. Open the [prototype folder](DotDecoy-Prototype/).
2. Run `Setup.cmd` once to create the environment and install dependencies.
3. Run `Start.cmd`, then open `http://127.0.0.1:8000/`.
4. In the setup wizard, choose the services and listening settings, then apply and restart.

For detailed setup and usage, see the [prototype README](DotDecoy-Prototype/README.md) (in Arabic).

## Technology

| Component | Technology | Role |
| --- | --- | --- |
| Runtime | Python 3.12 | Runs the prototype on Windows |
| Honeypot | OpenCanary 0.9.10 | Runs decoy services and records events |
| API server | FastAPI and Uvicorn | Serves the dashboard and API |
| Storage | SQLite | Stores collected events |
| Dashboard | HTML, CSS and JavaScript | Displays local status and activity |

## Testing and scope

In an isolated Python 3.12 staging environment, all 28 unit tests passed. OpenCanary 0.9.10 pins passlib 1.7.1, while the documented setup installs passlib 1.7.4 afterward; pip reports a dependency conflict.

This is a prototype for a controlled lab. Keep the dashboard local and do not expose it to untrusted networks.
