# Signing in

Pando and OpenSmash are community online services. Each needs its own account. You sign in once on your phone; you never type your password on the Switch. Rooms by code and rooms by address need no account.

[Back to the main page](../README.md)

## Before you start

| You need | Why |
| --- | --- |
| An account with the service | OpenSmash takes an e-mail address or Discord. |
| A phone on the **same Wi-Fi** as the Switch | The phone opens a page served by the Switch. |
| Wi-Fi you trust | Others on the network could swap the link or the account. |
| The right date and time on the Switch | Sign-in fails when the date is wrong. |
| In Eden only: **Airplane Mode** off | Eden 0.3.1 and newer start with it off. [Where to find it](INSTALL.md#eden-airplane-mode) |

## Sign in

The steps are the same for Pando and OpenSmash. The Switch is on the left, the phone on the right. The QR code in the clips is only a picture: scan the one on your own screen.

| Pando | OpenSmash |
| --- | --- |
| <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/2e4f0b02525b34ddb326963ecb8e2494977ca5af" autoplay muted loop playsinline controls></video><br>[Open clip](media/ssc-032-sign-in-pando-steps.mp4) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/97a1544724e0975321cbcd14118627067bc1fc44" autoplay muted loop playsinline controls></video><br>[Open clip](media/ssc-032-sign-in-opensmash-steps.mp4) |

| Step | What to do |
| --- | --- |
| 1. Open the menu | At the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**. |
| 2. Pick the service | Choose **Online Settings**, then set **Service** with **Left** or **Right**. |
| 3. Start | Choose **Sign In**. A QR code appears on the main menu. Leave it open; **B** ends the sign-in. |
| 4. Scan | Scan the QR code with your phone. A page called **Switch sign-in** opens. |
| 5. Log in | Tap **Sign in** and finish the login. For Pando then tap **Authorize**. |
| 6. Copy the address | The phone then opens an address that starts with `http://127.0.0.1`. **It does not load. That is expected.** Copy the whole address. |
| 7. Send it | Go back to the first page, paste it into **Return address** and tap **Send**. |
| 8. Done | The phone says **Received. Go back to the game.** **Online Settings** shows your **Account**. |

You stay signed in, also after a restart, until you choose **Sign Out**. That also ends the sign-in at Pando or OpenSmash.

## In Eden

It works the same way, with these differences.

| Check | What to do |
| --- | --- |
| The phone must reach your computer | Let Eden through the computer's firewall. |
| You are in an Eden multiplayer room | Leave it first. |
| Eden runs on your phone | Do the phone steps on a second phone or tablet. |

## If it does not work

| What you see | What to do |
| --- | --- |
| **No Pando account** or **No OpenSmash account** on **Online** | You are not signed in yet. Follow the steps above. |
| **The console's date is wrong. Set it in System Settings, then try again.** | Do that. |
| **No network. Turn off Airplane or Offline mode.** | Do that, and check that the Switch or the emulator is online. In an emulator, SSC also says [where to find it](INSTALL.md#eden-airplane-mode) in Eden. |
| The sign-in ends by itself | It has a ten-minute limit. Choose **Sign In** again. |
| The phone page does not open | Use the same Wi-Fi as the Switch, and check the Eden rows above. |
| **Sign in again** | Choose **Sign In** and repeat the steps. |

## What is kept

<details>
<summary>Passwords, addresses and saved files</summary>

- The address you copy holds a one-time sign-in code. Do not share it.
- The console takes one address that belongs to this sign-in and exchanges the code with the service itself.
- Your password and the phone's cookies never reach the console.
- For Pando, only the account's access token is kept, sealed like the OpenSmash session, in `smash-switch-connect/pando/session.bin`.
- For OpenSmash, only the renewable credential is saved. **Sign Out** removes it.
- The saved sign-in is locked to the console's identifier. An emulator that gives none, such as stock Eden, gets one that SSC makes once and keeps in its folder (`seal.id`). On a Switch without an identifier, sign-in lasts for this boot.
- The saved sign-in stays over restarts. It goes when you choose **Sign Out**, sign in again, or the service no longer accepts it.
- This protects against a copied SD file being loaded on another console and against tampering; it does not protect against someone who has both the SD and that console's identifier.

</details>
