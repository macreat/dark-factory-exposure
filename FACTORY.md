# The factory

Four coding-agent seats share one Band Desktop room and one Git repository.
They plan, build, test and review a service without help from a person.

## Seats

| Seat | Owns | Model | Effort |
| --- | --- | --- | --- |
| [Planner](mandates/planner.md) | Reading the job, briefing the band and closing each stage | claude-sonnet-5-5 | medium |
| [Tester](mandates/tester.md) | Independent acceptance tests and measurements | claude-sonnet-5-5 | high |
| [Builder](mandates/builder.md) | The product code | claude-opus-5-5 | high |
| [Reviewer](mandates/reviewer.md) | Accepting a stage or sending it back | claude-sonnet-5-5 | high |

All seats run in Claude Code.
They also load the operator's general working guidelines, copied without changes in [mandates/shared/CLAUDE.md](mandates/shared/CLAUDE.md).
Those guidelines apply to every project and say nothing about this job.

```
job -> Planner -+-> Builder -+-> Reviewer -> Planner (next stage)
                +-> Tester --+      |
                      ^             v
                      +-- Builder <-+  (findings)
```

## House style

Every interface follows [mandates/shared/DESIGN.md](mandates/shared/DESIGN.md).
It covers look and behaviour only, so it works for any job.

## Design choices

- **Tests come from the requirements, not from the code.** Tester and Builder get the same brief at the same time, so the tests do not copy the builder's mistakes and nobody waits.
- **Nobody accepts their own work.** Reviewer reruns the checks and compares the product with a checklist made from the requirements.
- **One stage at a time.** Planner opens the next requirements only after the current stage is accepted, and closed stages do not change.
- **Simple first, then better.** Builder finishes a plain working version before improving the result the job measures.
- **The larger model goes where the hardest work is.** Builder runs the larger model. The other seats run a smaller one to save cost.

## How it catches bad work

- A handoff without a commit, commands and results is returned.
- Reviewer sends all its findings together, each with the steps to reproduce it.
- The last check of a stage runs in a clean container with no outbound network.
- An improvement is measured again on new inputs before it counts.
- If the same finding comes back three times, Planner narrows the work or changes the approach.

## Stand it up

1. Install Band Desktop and sign in. Install Claude Code and sign in.
2. Create one agent per file in `mandates/`, with the same name, model and effort as the file. Use the file as its instructions.
3. Set the working directory of every agent to an empty Git repository, and the permission mode to Auto.
4. Create a room with the four agents.
5. For each stage, mention Planner in one message with the job: where that stage's requirements are, where the result goes and how to run the checks.
   The messages we sent are in the room, and their text is the same for every stage except the stage number.
6. Do not write in the room again until Planner posts the stage's closing report, then send the next stage.

## Results

Measured on the submitted run, in the room exported in [room.json](room.json).
Times are Bogota time (UTC-5).

| Stage | Brief sent | Accepted by Reviewer | Shipped checks, isolated | Loss against the starting policy |
| --- | --- | --- | --- | --- |
| 1 | 21 Dec 16:39 | 21 Dec 17:36 | pass 8/8 | 0.487 on fresh seeds |
| 2 | 21 Dec 18:02 | 22 Dec 06:00 | pass 12/12 | 0.424 on fresh seeds |
| 3 | 22 Dec 06:05 | 22 Dec 08:25 | pass | 0.27 to 0.39 on fresh seeds |
| 4 | 22 Dec 08:38 | handed to Reviewer 11:38, review not finished by the deadline | pass (isolated run, 6/6) | - |

"Loss" is the quarter's loss of our planner divided by the loss of the policy each spec describes, on seeds that were not used to tune it.
Lower is better.

### Time

- Stage 1 took 57 minutes from brief to acceptance, with no interruption.
- Stage 2 took about 2 hours and 10 minutes of working time, spread over 12 hours.
  The rest was waiting: a usage limit stopped every seat from 18:21 to 23:50, and the PC slept from 01:06 to 05:25.
- Stage 3 took about 2 hours from brief to acceptance, from 06:05 to 08:25.
  The weekly usage limit stopped every seat at 06:23, and the band resumed at 06:33.

### Model spend

From [usage.json](usage.json), for the four seats of the submitted run only.

| Model | Seats | Output tokens | API-equivalent cost |
| --- | --- | --- | --- |
| claude-sonnet-5-5 | Planner, Tester, Reviewer | 703,426 | $26 |
| claude-opus-5-5 | Builder | 340,946 | $26 |
| Total | | 1,044,372 | $52 |

The cost uses Anthropic's list prices, with cache writes at the 5-minute rate; at the 1-hour rate the total is $60.
We paid through a Claude subscription, so this is what the same work would cost through the API, not what we were billed.
Most of the cost is cache reads: each seat rereads its long context on every turn.

### What it caught

- **Stage 2 was sent back with six findings.** The serious one: `POST /plans` took 1.1 to 1.2 s on a dense fleet, over the 1 s limit. Builder fixed all six in one commit, and the same plan then took at most 0.125 s.
- **Planner's own mistake was caught in stage 1.** Planner read the token request body one way; the band checked it against the shipped sample and Planner corrected the brief before any code depended on it.
- **Tester caught a stage-1 compatibility bug in stage 2:** refusals replayed after importing a stage-1 export used stage-2 wording.
- **Builder committed Tester's files by mistake once** and took them out in the next commit, so every test file stays Tester's.

### Human input

Every message a person sent to the room is listed here, so the judges can weigh it.

| When | What |
| --- | --- |
| 21 Dec 16:39 | The stage 1 brief |
| 21 Dec 18:02 | The stage 2 brief, after the stage 1 closing report |
| 21 Dec 23:50 | "The Claude usage limit stopped every seat at 18:21 (Bogota time). It has reset now. Continue stage 2 from where the band stopped." |
| 22 Dec 06:05 | The stage 3 brief, after the stage 2 closing report |
| 22 Dec 06:33 | "The Claude usage limit stopped every seat . It has reset now. Continue  from where the band stopped." (the same notice, sent with the times left blank by mistake) |
| 22 Dec 08:38 | The stage 4 brief, after the stage 3 closing report |
| 22 Dec 11:25 | "The Claude usage limit stopped every seat at 09:17 (Bogota time). It has reset now. Continue stage 4 from where the band stopped." |

The two limit notices give no hint, design choice or verdict.
Without them the seats would have stayed stopped, because a seat that hits the limit does not wake up on its own.

### What did not work

- **The factory outgrew a personal plan.** Four seats, one of them on the larger model, used a five-hour allowance in under two hours, and then the weekly allowance.
  A team plan or API keys would have let the run finish without pauses.
- **Stage 4 is in this repository but not accepted by Reviewer.** We sent its brief at 08:38. The five-hour usage limit stopped every seat from 09:17 to 11:20; after an 11:25 notice that it had reset, Builder handed off 88aa093 at 11:38 and the isolated harness run passed stages 1 to 4 (highest contiguous 4). Reviewer had not finished its review at the deadline.
- **The PC slept overnight** and stopped the band for four hours.
  Long runs need power settings that never sleep.


## Before the submitted run

We tested the factory once before, on 21 Dec from 07:38.
That run stopped at the usage limit after 14 minutes, so we archived it and started again in a fresh room and a fresh repository.
Nothing from it is in this repository or in room.json.
