# Online services

The game's **Online** button normally goes to Nintendo. This plugin can point it at a community service instead: **Pando** or **OpenSmash Online**. Each community service keeps its own save; your Nintendo save is not written.

[Back to the main page](../README.md) · [Signing in](SIGN-IN.md)

**In Eden, turn Airplane Mode off first.** While it is on, Pando and OpenSmash Online cannot connect. [Where to find it](INSTALL.md#eden-turn-off-airplane-mode)

## Change service

| Your controller | What to do at the main menu |
| --- | --- |
| Most controllers | Highlight **Online** and press **L3** (click the left stick). |
| GameCube controller (no L3) | Highlight **Online** and hold **X and Y**, nothing else, for half a second. |

The order is Nintendo, Pando, OpenSmash Online. The same X + Y hold works on every controller. A GameCube pad reaches the game as L → L, R → R, Z → ZR and C-stick → right stick; it has no ZL. The hold can be [turned off](SETTINGS.md).

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c13f407c7947f1b735225c9744b0c6b859e90812" autoplay muted loop playsinline controls></video><br>[Online button](media/v021-online-count.mp4)

Watch: the name and player count on **Online** (from a Switch).

## What the button shows

Every service other than Nintendo shows its name on the Online button. Nintendo shows nothing extra.

| Service | It can also show |
| --- | --- |
| OpenSmash | Players and open rooms in your lobby, for example **12 online, 3 rooms**. With a private code set, only players using that code. |
| OpenSmash with **Region: Auto** | The chosen region takes a turn, for example **Auto: NA East**. The Region row reads **Region: Auto (NA East)**. |
| Pando | **Pando Online**, how many are playing (**21 online**) and how many are on each (**16 Eden, 5 Switch**). |

Quickplay then uses that service and its own save.

## Play

| What | How | Watch |
| --- | --- | --- |
| **Quickplay** | Search, get matched, fight, see Results. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/de042d786757c56cedd09fbcfd6f1332bb5dca4c" autoplay muted loop playsinline controls></video><br>[Quickplay](media/v021-quickplay.mp4)<br>Watch: search, match, results. |
| **Battle Arenas** | Pick a public arena, join, step into the ring, fight. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/935c3169a08235e66bbbda34c4007393c2e2f704" autoplay muted loop playsinline controls></video><br>[Battle Arenas](media/v021-arena.mp4)<br>Watch: join an arena and fight. |

*The Online button, Quickplay and Battle Arenas clips are from a Nintendo Switch on OpenSmash Online.*

## OpenSmash extras

| What | How |
| --- | --- |
| Play only friends (private code) | While the service is Nintendo, open the plugin menu, choose **OpenSmash → Quickplay settings**, select the service, set **Solo: Private code**, choose **Enter private code**, then **Save Solo settings**. Players with the same code are matched with each other. |
| Mods | OpenSmash pairs only players whose mod lists match. Otherwise the button shows **Mods don't match**. |

## Pando

Pando has Quickplay and Battle Arenas: list, join, join by Arena ID and create. [Sign in](SIGN-IN.md#sign-in-to-pando) first; until you do, **L3** shows **No Pando account** and moves on.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/233a4945645fca07b4b7c7f62a6783fa084bcd9f" autoplay muted loop playsinline controls></video><br>[Pando](media/v030-pando-online.mp4)

Watch: switching to Pando and its player counts on **Online**.

| Good to know | Detail |
| --- | --- |
| Where you play from | SSC tells Pando: **Nintendo Switch**, **Eden desktop** or **Eden Android**. |
| If that is wrong | Set it in [the settings file](SETTINGS.md). |
| Eden on Android with the dynarmic CPU | Shows as **Eden desktop**. |
| Eden with the native CPU on an ARM computer | Shows as **Eden Android**. |
| Switch and Eden players | Not kept apart. |
| Arenas | An arena ends for everyone when its host leaves. That is how the game's arenas work on Pando. |

## What was tried on Pando

| Where | Result |
| --- | --- |
| Eden desktop | SSC made an arena, another player joined, and one fight ran to its normal end. |
| Eden for Android (Galaxy S21) | SSC told Pando **Eden Android** by itself and Pando accepted it. No match was played on the phone. |
| Nintendo Switch | SSC told Pando **Switch** by itself. Pando Online opened and a Quickplay search ran for ten minutes. It found nobody, so no Pando match has been played on a Switch. |
