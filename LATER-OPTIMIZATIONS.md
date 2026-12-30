# Later optimizations

Internal notes. Nothing here goes into release notes.

## Room worker wake (adopted design: E2)

The worker waits for a game send or room socket data instead of sleeping its
whole period. A waiter thread polls the room socket and never reads it.

Known limits of the adopted design:

- Rare long worker passes remain. One match showed a pass time p99 of
  114-120 ms. Most long passes sit in the room (socket) phase.
- A wake can be lost. The send hook signals without taking the mutex, so a
  signal that lands between the worker's last check and the start of its wait
  finds no waiter. The worker then serves it at its timeout (5 ms in a room).
- The worker and the waiter run at kernel priority 48 on core 0. The game main
  thread runs at 44 on core 0 and preempts them whenever it is ready.

Parked candidates:

| Candidate | What it does | Status |
|---|---|---|
| E3 wake-word park | Park on one wake word with the kernel address arbiter, so a late wake is never lost | Keep for later |
| E3 early outbox drain | Send queued game frames before the room tick on a send-woken pass | Keep for later |
| E3 socket-first timer passes | An extra room tick before each timer pass | Drop: it made the guest worse |
| E4 priority 43, cores 1-3 | Run the worker and waiter just above the main thread, off core 0 | Built, not measured |
| E5 wait changes | Events checked before the deadline, early drain on any pass with a send | Built; three seat runs stopped at the room-code step, cause not found |
| Sign Out of Pando: offline at once | Pando's Eden also reports offline before it revokes; SSC lets the online mark expire after 2 minutes | Keep for later |
