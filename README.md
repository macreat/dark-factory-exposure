# mCs - Dark Factory Hackathon

Team: mCs.
Track: `exposure`.

Four coding agents in one BAND Desktop room built the Exposure service, stage by stage.
A person sent one message per stage and otherwise only watched.

Status: stages 1 to 3 are accepted by the band's Reviewer. Stage 4 passes the shipped checks in an isolated run (highest contiguous stage 4) but its review was not finished by the deadline.

## Run it

Each stage folder is a complete service.
Its `RUN.md` has the exact commands; the short version is:

```sh
cd stage-2
docker build -t exposure-stage-2 . && docker run --rm -p 8080:8080 exposure-stage-2
```

The operations dashboard is at `http://localhost:8080/dashboard` (stage 2 and later).
Open it with the ops token you set through the API.

## How to read this repository

| Path | What it is |
| --- | --- |
| [FACTORY.md](FACTORY.md) | How the factory works, what it cost, what went wrong and how to stand it up |
| [mandates/](mandates/) | The standing instructions of each seat |
| `stage-1/` to `stage-3/` | One complete service per stage, written by the seats |
| [room.json](room.json) | The full BAND room of the submitted run, unchanged |
| [usage.json](usage.json) | The tokens the four seats used, per model |

## Who writes what

Only the seats wrote code under `stage-1/` to `stage-3/`.
Each commit there names the seat that made it.
People wrote only the documents at the root and the mandates, before the run started.
