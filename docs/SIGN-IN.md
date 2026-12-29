# Signing in

Pando and OpenSmash are community online services. Each needs its own account. You sign in once on your phone; you never type your password on the Switch. Rooms by code and rooms by address need no account.

[Back to the main page](../README.md)

## Before you start

| You need | Why |
| --- | --- |
| An account with the service | OpenSmash signs in through Discord. |
| A phone on the **same Wi-Fi** as the Switch | The phone opens a page served by the Switch. |
| Wi-Fi you trust | Others on the network could swap the link or the account. |
| In Eden only: **Airplane Mode** off | Otherwise nothing connects. [Where to find it](INSTALL.md#eden-turn-off-airplane-mode) |

## Sign in to Pando

| Step | What to do | Watch |
| --- | --- | --- |
| 1. Open the menu | At the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/6a098b8fb873a5f1e03ef12eb8ebb36756f413e0" autoplay muted loop playsinline controls></video><br>[Open the menu](media/v020-dashboard.mp4)<br>An older version: today's list is longer. |
| 2. Open the Pando account page | Choose **Account**, press **B**, then choose **Account** again. The top line now mentions Pando. | *Clip follows: opening the Pando account page.* |
| 3. Start | Choose **Sign in**. A QR code appears on the Local Wireless screen. Leave that screen open; **B** ends the sign-in. | *Clip follows: the QR code on the Switch.* |
| 4. Scan | Scan the QR code with your phone. A page called **Switch sign-in** opens. | *Clip follows: scanning with the phone.* |
| 5. Log in | Tap **Sign in**, sign in to Pando and tap **Allow**. | *Clip follows: the Pando login, password blocked out.* |
| 6. Copy the address | The phone then opens an address that starts with `http://127.0.0.1`. **It does not load. That is expected.** Copy the whole address. | *Clip follows: copying the return address, hidden.* |
| 7. Send it | Go back to the first page, paste it into **Return address** and tap **Send to Switch**. | *Clip follows: pasting and sending.* |
| 8. Done | The phone says **Received — return to the Switch.** The Switch shows **Pando: Signed in**. | *Clip follows: the signed-in message on the Switch.* |

## Sign in to OpenSmash

| Step | What to do | Watch |
| --- | --- | --- |
| 1. Open the menu | At the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**. | *Clip follows: opening the menu.* |
| 2. Open the account page | Choose **Account**. If the top line mentions Pando, press **B** and choose **Account** again. | *Clip follows: the OpenSmash account page.* |
| 3. Start | Choose **Sign in**. A QR code appears on the Local Wireless screen. Leave that screen open; **B** ends the sign-in. | *Clip follows: the QR code on the Switch.* |
| 4. Scan | Scan the QR code with your phone. A page called **Switch sign-in** opens. | *Clip follows: scanning with the phone.* |
| 5. Log in | Tap **Sign in** and finish the login, which goes through Discord. | *Clip follows: the login, password blocked out.* |
| 6. Copy the address | The phone then opens an address that starts with `http://127.0.0.1`. **It does not load. That is expected.** Copy the whole address. | *Clip follows: copying the return address, hidden.* |
| 7. Send it | Go back to the first page, paste it into **Return address** and tap **Send to Switch**. | *Clip follows: pasting and sending.* |
| 8. Done | The phone says **Received — return to the Switch.** The Switch shows **Signed in**. | *Clip follows: the signed-in message on the Switch.* |

You stay signed in until you choose **Sign out** on the same account page.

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
| **No Pando account** or **No OpenSmash account** when you press **L3** | You are not signed in yet. Follow the steps above. |
| The sign-in ends by itself | It has a ten-minute limit. Choose **Sign in** again. |
| The phone page does not open | Use the same Wi-Fi as the Switch, and check the Eden rows above. |
| **Sign in again** | Choose **Sign in** and repeat the steps. |

## What is kept

<details>
<summary>Passwords, addresses and saved files</summary>

- The address you copy holds a one-time sign-in code. Do not share it.
- The console takes one address that belongs to this sign-in and exchanges the code with the service itself.
- Your password and the phone's cookies never reach the console.
- For Pando, only the account's access token is kept, sealed like the OpenSmash session, in `smash-switch-connect/pando/session.bin`.
- For OpenSmash, only the renewable credential is saved. **Sign out** removes it. If the console identifier is unavailable, sign-in lasts for this boot. This protects against a copied SD file being loaded on another console and against tampering; it does not protect against someone who has both the SD and that console's identifier.

</details>
