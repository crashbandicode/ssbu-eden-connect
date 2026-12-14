# Smash Switch Connect

Play Smash Ultimate with stock Eden players from a Switch through **Local Wireless**. Ordinary Local Wireless and online play keep their native connections.

## Install

With Smash **13.0.5**, Skyline and ARCropolis installed, close Smash. Remove the old `libssbu_eden_connect.nro`, then install the v0.2.0 development NRO at this path. Keep only one copy of the plugin.

```text
atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libsmash_switch_connect.nro
```

## Connect

Set up hosting first. On both forms, set **Players** to **Eden** for current Eden, or **OpenSmash** for the v0.5.9 Eden-compatible room client. Everyone in the room must use the same profile. Room passwords accept up to 32 characters.

| Step | What to do | Watch |
| --- | --- | --- |
| **Open Smash Switch Connect** | On Switch, press **ZR** at Main. Highlight **Local Wireless**, press **Left**, then **A**. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/5174ffa9471c7b56c9c185061e35f6531268f6f8" autoplay muted loop playsinline controls></video><br>[Eden capture](docs/media/open-eden-connect.mp4) |
| **Switch joins** | Choose **Join Eden room**. Enter the Eden host’s IPv4, UDP port and password. Select **Join**, then request the host’s lobby in the Rooms List. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c86acf7473a4988b903c89c7a235cd2227584988" autoplay muted loop playsinline controls></video><br>[Eden capture and Switch](docs/media/join-eden-room.mp4) |
| **Eden hosts** | First choose **Multiplayer → Create Room** and set a password. In Smash, choose **Local Wireless → Create a Room**. Accept the challenger with **OK**. | ![Eden Create Room window](docs/media/create-dialog.png)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/49c6c55ff0b8f7b14e5faf7f36acc263393ef980" autoplay muted loop playsinline controls></video><br>[Eden host](docs/media/eden-approve.mp4) |
| **Switch hosts** | Choose **Host Eden room**. Set the port and password, then select **Host**. Share **Tell guests** and the password. Choose **Create a Room** in Smash. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/8e94cb314a4f8e430fc6f590ca70c05c659b7757" autoplay muted loop playsinline controls></video><br>[Eden capture](docs/media/host-on-switch.mp4) |
| **Eden joins** | Choose **Multiplayer → Direct Connect to Room**. Enter the host’s exact address, port and password. Open Smash’s **Local Wireless** and request entry. | ![Eden Direct Connect window with example values](docs/media/direct-dialog.png)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/ebd4f8a4ee07cd7aa78c9385064a514a17e2e3ab" autoplay muted loop playsinline controls></video><br>[Eden guest and Switch](docs/media/eden-request.mp4) |
| **Wrong password** | Press **B** once. Reopen Join and enter the password again. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/6856ce5e2324554820c4046abb147638a281451b" autoplay muted loop playsinline controls></video><br>[Eden capture](docs/media/wrong-password.mp4) |
| **Host left** | Choose **Close** on the communication error to return to Main. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/8537c851a79271a2a8c849da06ff9dee00cc3ef1" autoplay muted loop playsinline controls></video><br>[Eden capture](docs/media/host-left-room.mp4) |
| **Public IP unavailable** | Hosting still works. Share the address yourself. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/4b608b6e3af25cf0ea517a9a3b80896fc7956306" autoplay muted loop playsinline controls></video><br>[Eden capture](docs/media/public-ip-unavailable.mp4) |

*December 13, 2026. Eden keyboards and status use v0.1.1 (`f7710e2f`). Switch footage uses v0.1.0 (`2aa57f44`). Addresses are examples.*

<details>
<summary>OpenSmash servers and Account</summary>

**OpenSmash → Join private host** takes an IPv4 address and UDP port (default 39420). **Host for OpenSmash** opens the relay. Both players then use Local Wireless to create or request the game. Use the default namespace `smash` on the PC. This route needs no account and supports eight players including the host. For internet hosting, forward the chosen UDP port. Official regions are pending. Eden-compatible rooms still use Join or Host Eden room. **Account** prepares local credentials from the native keyboards or an optional UTF-8 file at `sd:/ultimate/smash-switch-connect/account.txt`. Use two lines, `email=<address>` then `password=<password>`. The file stores plaintext on the SD card. The dashboard shows only whether each field is set. Service sign-in is pending.

</details>

<details>
<summary>Network limits</summary>

For internet play, forward the selected **UDP** port to the host’s LAN address. Carrier-grade NAT can prevent inbound hosting. On LAN, use the Host form’s console IP. Hosting asks Cloudflare STUN (`stun.cloudflare.com:3478`) for the public IPv4, with Google (`stun.l.google.com:19302`) as fallback.

</details>

<details>
<summary>Passwords, starting a match and removal</summary>

The keyboard masks passwords. Join remembers the last successful address and port. Host remembers its port separately. Once both fighters are ready, the host starts with **L+R**. Use Smash’s room exit controls to leave. To uninstall, close Smash and delete the NRO.

Play with people you trust. Room passwords control admission. Game packets do not authenticate their sender. Eden applet debug logs can record keyboard input. Other plugins reading `nn::ldn` directly see the real radio.

</details>

<details>
<summary>Validation, build and license</summary>

[Hardware and Eden results](VALIDATION.md) · [Automation and technical limits](docs/OPERATING-NOTES.md)

Build with `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo skyline build --release`. [MIT license](LICENSE). Developed with the assistance of AI.

</details>
