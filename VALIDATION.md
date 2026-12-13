# Hardware and Eden validation

## December 13, 2026 · v0.1.1 pre-release in Eden

Two Eden seats ran the release build `f7710e2f` with the 22-plugin lineup. The host’s displayed public IPv4 matched an independent check. Blocking both discovery attempts showed **Public IP: unavailable**. The same password room still admitted its guest. The Host form remembered port 25137. The address keyboard showed digits and a period, and the port keyboard showed digits.

Both seats ranked Daisy first and Sheik second. Both detectors ended at frame 1511 with no desync. After the host closed the room, the guest dismissed Smash’s disconnect message, returned to Main and hosted a fresh password room. The former host cancelled an empty address field, reopened it, retyped, and joined. The physical keyboard crash did not reproduce in Eden; the input that also navigated the underlying dashboard did, and the fix kept the form in place. This build awaits Switch testing.

## 2026-12-13 · Nintendo Switch and stock Eden over LAN

Release build `2aa57f442334b8688beb633d84c46daa4f9bb99c` booted on Switch. With the Switch as guest and then as host, the host approved the challenger and both seats played to results. Both ranked Simon first and Pyra second in each match. The Switch returned to Main in both roles. With an incorrect password, the Switch showed **Wrong password** and the host stayed alone. The end of the guest match falls in a gap in the physical recording. The paired results pictures cover it. The Eden guest’s return to Main after the Switch closed its room was unobserved in this session.

The shipped NRO is 311,296 bytes. SHA-256: `201575610d9b8b1f31ca818de9c17dd1514270cd83d6ee1c284ff55db76769b6`. The release tag adds documentation and footage to the hardware-tested source. The build embeds the source revision.

<details>
<summary>Earlier development runs and investigations</summary>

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

For the countdown failures in flights 3 and 4, cause not established. Flight 4 recorded 1,366 refused sends. Flight 5 split the send and receive locks and moved recording until after both players were onstage. Flight 5 used a /16 broadcast address while stock Eden used /24. Other plugins calling nn::ldn directly see the real radio. Flight 5 predated heap instrumentation. The first instrumented guest on 67d78b6b measured 791,455 bytes.

## 2026-12-12 · Plugin host with a stock Direct Connect guest

On XPS, host release `573fcde2` refused the incorrect password and admitted the stock guest with the correct password. The host approved its Local Wireless request. Both seats selected fighters and showed Ready. The host issued native L+R. The controller script played Palutena versus Pyra. Both seats showed Game Set at 0:40.53, Palutena first with one KO and Pyra second with one fall. Both detectors recorded end frame 1494. Both players returned to character select. The guest confirmed leave and saw the host alone in Rooms List. The host showed P2 None. Its command-file leave also completed. Host Rust-heap peak was 787,928 bytes with zero measured hook allocations. Both seat logs were free of crash signatures during play. During teardown the guest refused game.stop and both processes were forcibly stopped. Both slots were released.

The review corrections include stock /24 broadcast handling, validation of assigned addresses, event initialization and bounded transport ownership. The host and guest sets qualify independently behind the 13.0.5 and 64-byte import checks. The host flight encountered a transient getter refusal while creating the first lobby and a same-port listener reuse failure. The instrumented release `67d78b6b` includes the corresponding snapshot and socket-close fixes. Other plugins that read nn::ldn directly still observe the real radio.

## 2026-12-12 · Corrected plugin-to-plugin match

Both plugin seats ran 9a5b7ebc on the XPS. The host closed and reopened port 34051. The guest's command file received wrong_password, then joined with two members. The host approved the native request. Before membership, all five host and all 27 guest Scan calls succeeded, as did their corresponding CloseStation calls. Both players showed Ready before native L+R. Both played the scripted one-stock match and displayed Game Set at 0:38.16. Both ranked Palutena first and Isabelle second. Both showed Isabelle out at 0:21 with one self-destruct, zero KOs and zero falls. Both detectors recorded end frame 1636. Both players returned to character select. After native guest leave, the guest saw one occupant and the host saw P2 None. Guest and host command-file leave each completed.
 
The plugin's measured peak Rust heap was 1,123,828 bytes as host and 1,107,336 bytes as guest. Both hook allocation counters and both console crash-signature counts were zero. The guest detector reported one evidence loss, the host zero. Both processes were forcibly stopped during teardown, with zero game.stop errors. Both slots were released.

## 2026-12-13 · In-game Join and Host

Yoga UI host `6e71b5a0` created a room with the masked password applet. The stock Direct Connect guest submitted the wrong password first and then the correct password. The host approved the challenger. Both played and ranked Lucario first and Donkey Kong second. Both reported peer end frame 834. The host used 867,203 bytes of peak Rust heap. The old shortcut displayed communication error 2618-0006 on deliberate Leave. Subsequent builds remove it and use the native exit.

Yoga UI guest `c8e299cd` joined a stock password host through the dashboard form. Wrong password and the correct retry produced distinct Rooms List outcomes. The host approved the challenger. Both played the one-stock match and ranked Sonic first and Shulk second. The guest confirmed Leave Battle in the native waiting room. It returned to Rooms List with “Left the room” while the host showed P2 None. The guest's measured peak Rust heap was 862,822 bytes.

On `58bd5dbc`, the stock seat reached the Quickplay menu but the plugin seat displayed black. Its first fault came from the dashboard update receiving an Online scene controller. The installed Quickplay jump target matched the exported dashboard callback. TrainingRooms and Eden Connect had both exported `frame`. The correction in `15d3903b` names all eight UI callbacks specifically for Eden Connect.

Yoga `eden-connect-quickplay-03` ran release `705ff552` on A against the same card lineup on B without Eden Connect. Both entered the same owned LAN Online room and used the recorded Quickplay route. A refused Join at Elite Smash. With the existing CPU Pilot driving both seats, the three-minute match ranked Sephiroth first and Pyra/Mythra second on both. Each detector recorded normal sync_end frame 11121 with desync_seen=0 and fault_code=0. All 111 room-worker samples after installation showed zero traffic. One prior attempt ended on inactivity and a second on excessive self-destructs. Those attempts did not reach results.

The Yoga UI host repeated the entire flow on `705ff552`. The masked Host form opened port 60790. Stock Direct Connect refused an incorrect password and accepted the correct one. Both seats played the one-stock match and recorded normal end frame 2387 with desync_seen=0. Both ranked Donkey Kong first with Sheik out at 0:34 after one self-destruct. From the waiting room the host chose the game's exit and confirmed closing the room. The host returned to Rooms List with “Left the room”. The guest received “The room has been shut down”. Both returned to Main. Host peak Rust heap was 866,972 bytes. The final release NRO is 307,200 bytes with 143,360 bytes of BSS. Neither hardware nor WAN play was tested.

</details>
