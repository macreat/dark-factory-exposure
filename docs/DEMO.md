
# Exposure — Demo Guide

**Team:** mCs  
**Hackathon:** Dark Factory Hackathon  
**Tested stage:** Stage 2  
**Test environment:** Windows, Docker Desktop and PowerShell

## 1. Overview

Exposure is a software vulnerability management and patch planning service. It identifies vulnerable deployments, evaluates exposure risks and generates patch plans based on available maintenance resources.

The application was developed by four AI coding agents collaborating through BAND Desktop: Planner, Builder, Tester and Reviewer.

This guide explains how to independently build, run and access the Stage 2 operations dashboard.

## 2. Prerequisites

- Git
- Docker Desktop or Docker Engine
- A modern web browser
- A terminal or PowerShell

Ensure Docker is installed and running.

```powershell
docker --version
docker run hello-world
```

A successful execution displays `Hello from Docker!`.

## 3. Clone the Repository

```powershell
git clone https://github.com/macreat/dark-factory-exposure.git
cd dark-factory-exposure
```

If you have already cloned the official repository, update your local copy:

```powershell
git pull
```

## 4. Build the Docker Image

Navigate to the Stage 2 directory:

```powershell
cd stage-2
```

Build the Docker image:

```powershell
docker build -t exposure-stage-2 .
```

Wait until the build completes successfully.

## 5. Start the Application

```powershell
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-2
```

The service should report that it is listening on port 8080.

Keep this terminal running and open another terminal for subsequent commands.

## 6. Verify Service Health

Open the following address in your browser:

http://localhost:8080/health

The expected response is:

```json
{"status":"ok"}
```

![Successful health check](screenshots/health.png)

## 7. Access the Operations Dashboard

Open:

http://localhost:8080/dashboard

The dashboard requires a valid operations token.

![Dashboard before authentication](screenshots/dashboard-login.png)

A fresh demo instance can be initialized using the test reset endpoint.

**Warning:** This endpoint resets application state. Use it only on a disposable local demo instance.

Run the following in a separate PowerShell terminal:

```powershell
$body = @'
{
  "teams": [
    {"team_id":"t1","token":"t1-tok"},
    {"team_id":"t2","token":"t2-tok"}
  ],
  "deployments": [
    {"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]},
    {"deployment_id":"d2","team_id":"t2","criticality":5,"windows":[1,4]},
    {"deployment_id":"d3","team_id":"t1","criticality":1,"windows":[0,1,2,3,4,5,6]}
  ],
  "feed_token":"feed-tok",
  "scanner_token":"scan-tok",
  "ops_token":"ops-tok"
}
'@

Invoke-WebRequest -Uri "http://localhost:8080/_test/reset" -Method Post -ContentType "application/json" -Body $body
```

Return to the dashboard, enter the example operations token `ops-tok` and click **Open**.

![Authenticated operations dashboard](screenshots/dashboard.png)

## 8. Understanding the Dashboard

The dashboard displays:

- Current simulation day
- Open exposures
- Overdue exposures
- Exploited and open vulnerabilities
- Current risk
- Exposure details by deployment, advisory, package and version
- Ecosystem filtering

A newly initialized instance displays day 0 and zero exposures because no vulnerability advisories or scan results have been submitted.

This is expected behaviour, not an application failure.

## 9. Troubleshooting

### Docker engine is not running

Open Docker Desktop and wait until the engine starts.

```powershell
docker info
```

### Port 8080 is already in use

Check running containers:

```powershell
docker ps
```

Alternatively, map the service to another available host port and update the browser URLs accordingly.

### Operations token is not recognized

Ensure the demo instance has been initialized and that the token matches the configured `ops_token`.

### PowerShell does not recognize `&&`

Run the Docker build and run commands separately, as shown in this guide.

## 10. Stop the Application

Press `Ctrl+C` in the terminal running the container.

The `--rm` option automatically removes the container after it stops.

## 11. Verification Results

| Check | Result |
| --- | --- |
| Docker image build | Passed |
| Container startup | Passed |
| Health endpoint | Passed |
| Dashboard loading | Passed |
| Operations token authentication | Passed |
| Initial dashboard rendering | Passed |

These results represent manual smoke testing of Stage 2. The full acceptance test suite and populated vulnerability scenarios were not independently tested as part of this demo.

## 12. Further Reading

- [Stage 2 execution instructions](../stage-2/RUN.md)
- [Factory architecture and results](../FACTORY.md)
- [Project overview](../README.md)
