# Eden validation

## 2026-12-12 · Private room admission

In XPS run `eden-connect-dd079cfa-flight`, stock Eden hosted a private room. Release `dd079cfa` ran on the guest. The guest command file produced `wrong_password` for an incorrect password and `joined` after the correct retry. The host roster showed the guest nickname `Switch381ce468`. A command targeting an unused UDP endpoint produced `unreachable`.

## 2026-12-12 · Local Wireless discovery

In XPS run `eden-connect-phase2-2`, guest release `9060e532` installed, joined the password room and listed the stock host in Smash. After the guest selected the host and requested entry, Smash displayed “Unable to join.” The host stayed on its waiting screen. Match results, desync detector readings during gameplay, and normal leave remain unverified.
## 2026-12-12 · Host approval and countdown

In XPS run `eden-connect-phase2-3`, release `85c2b387` joined the password room. Paired stills `window-003` and `window-024` record the request and admission. The stock host reported 2/8 in its native waiting room and both players became Ready. After the host pressed L+R, the guest reached the stage and displayed a communication error at 6:59.98. The host remained on Get Ready. No scripted attacks, agreeing results or normal leave were observed. The host's trace recorded successful 1440-byte and 1456-byte sends after Start. Guest logs reported proxy drops without timestamps that could establish a cause.

## 2026-12-12 · One-stock match start

XPS run `eden-connect-phase2-4` used guest release `da633d13` and a stock host with one stock, a one-minute limit, no items, stage hazards off and FS meter off. The host approved the guest. Both screens showed Simon and Pyra/Mythra Ready. Both entered Get Ready after L+R. The guest showed a communication error there while the host reached the versus screen. The host's 1,360-byte and 1,440-byte datagrams reached the guest intact. The guest trace recorded 1,366 failed broadcast sends with errno 11 during the transition. The pair was released without results or a normal in-game leave.

## 2026-12-12 · Guest completes a match with a stock host

In XPS flight 5, guest release `bd59f063` joined the password room by command file. Stock Eden approved the Local Wireless request. Both seats showed Ready, entered the stage after the host pressed L+R, played the scripted inputs and saw GAME SET at 0:33.58. Both ranked Simon first and Pyra second. Both returned to character select. After the guest confirmed the native leave dialog, the guest saw the host alone in Rooms List and the host showed P2 None. Neither console log contained a crash signature. Both desync detectors reported the same end frame (1911). The guest detector reported one evidence loss.

For the countdown failures in flights 3 and 4, cause not established. Flight 4 recorded 1,366 refused sends. Flight 5 split the send and receive locks and moved recording until after both players were onstage. The guest uses a /16 broadcast address while stock Eden uses /24. Other plugins calling nn::ldn directly see the real radio. Guest Rust heap peak remains open until the first instrumented flight on `94bca154` or later.
