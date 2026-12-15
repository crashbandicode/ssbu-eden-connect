# Automation and technical limits

For the player controls and connection videos, see the [connection guide](../README.md#connect).

<details>
<summary>Automation entry</summary>

To enable file automation, create an empty `sd:/ultimate/smash-switch-connect/developer-automation` before starting Smash. The same opt-in applies on isolated developer boots. The automation marker alone preserves ordinary Nintendo Online. Without the automation marker, SSC skips command polling and SD event logging. Startup still discards a stale command.

After the install line appears in `sd:/ultimate/smash-switch-connect/events.log`, atomically rename one complete UTF-8 file to `sd:/ultimate/smash-switch-connect/command.txt`. Use `join <IPv4> <port> <password>`, `host <port> <password>`, or `leave`. The remainder of a Join or Host line is the password, including spaces. The worker removes the file before acting. Wait for its outcome before publishing another. Startup discards a stale command.

On the Main Menu, highlight the native Local Wireless dashboard row, issue Join or Host, then press A after `pending: enter local wireless`. From the stock Rooms List, the command reports `pending: re-enter local wireless`. Return to Main and deliberately re-enter through the native Local Wireless row. The pending selection stays in memory. Cancel, a different destination, a new command, or closing the game discards it.

</details>

<details>
<summary>Wi-Fi safe</summary>

Smash Switch Connect opens a room socket only after a deliberate entry into Local Wireless. Ordinary entry uses the stock radio. For stock visits, the socket and wireless hooks pass calls directly to the SDK. If an Smash Switch Connect room ends while Smash still has its virtual Local Wireless visit open, the game receives disconnected wireless state until it finalizes that visit, leaves the scene, or starts a new native visit. The disconnected visit has no room socket. Online refuses a room command. Leaving Local Wireless revokes game traffic immediately. The worker may send a final room disconnect to existing peers, then closes the socket within one second or immediately on entry to Online. In an owned Eden Quickplay match with the plugin installed on one seat, both seats recorded normal end frame 11121 with zero desync detected. All 111 plugin traffic samples across that boot were zero.

An idle Socket call passes straight to the SDK. If it stays there while another thread opens and closes a virtual socket and then receives that same descriptor number, one operation on the unrelated socket could be refused inside Local Wireless. This has not been observed.

</details>

<details>
<summary>Security notes</summary>

The Switch software keyboard supports masked password entry. In Eden, enabling applet debug logging can write submitted keyboard text to the emulator’s own log. Other plugins that call nn::ldn directly see the real radio.

Anyone who has the room password can send traffic to the other members. A stock Eden host checks the password for normal Join, but does not check that every sender of game traffic joined the room or owns the source address it claims. Guests cannot verify who sent a packet. Use a unique password, share it only with the people you play with, and do not rely on it to filter hostile traffic.

ENet uses its default inbound fragment assembly limits before Smash Switch Connect can validate a room packet.
Scan, Connect and CreateNetwork first initialize a completion cell in an exclusively owned, worker-prepared ticket. This hook path allocates no memory.

</details>
