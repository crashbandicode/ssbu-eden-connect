# Online services

The game's **Online** button normally goes to Nintendo. This plugin can point it at a community service instead: **Pando** or **OpenSmash Online**. Each community service keeps its own save; your Nintendo save is not written.

[Back to the main page](../README.md) · [Signing in](SIGN-IN.md)

**In Eden, Airplane Mode must be off.** Eden 0.3.1 and newer start with it off. [Where to find it](INSTALL.md#eden-airplane-mode)

## Pick a service

At the main menu highlight **Online** and press **L3** (click the left stick). On a GameCube controller, hold **X and Y**, nothing else, for half a second. A list opens: **A** picks, **B** cancels.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/47fa0c9bba7411472313662d1d6cbbc6f29c00c7" autoplay muted loop playsinline controls></video><br>[The service list](media/ssc-032-service.mp4)

| Good to know | Detail |
| --- | --- |
| What is in the list | OpenSmash, Pando, services you added by file, and Nintendo last. |
| The dot and words | Green **Signed in**, red **Signed out**, gray **Checking** or **Unknown**. Nintendo shows what SSC last saw. |
| A signed-out service | You can pick it, then sign in. |
| After a restart | Your choice is remembered. It never changes to Nintendo by itself: if the service cannot open, **Online** says why. |

The GameCube hold can be [turned off](SETTINGS.md). A GameCube pad reaches the game as L → L, R → R, Z → ZR and C-stick → right stick; it has no ZL.

## Online Settings

Open the plugin's menu (**ZR**, highlight **Local Wireless**, **Left**, **A**) and choose **Online Settings**.

| Row | What it does |
| --- | --- |
| **Selected Service** | The service **Online** uses. **A** opens the same list as **L3**. |
| **Service** | Whose settings you are looking at. It does not change the selected service. |
| **Sign In** / **Sign Out** | [Signing in](SIGN-IN.md). |
| **Account** | Your account name, when known. |
| **Region**, **Room**, **Room Code**, **Browse Rooms** | OpenSmash only, when signed in. |

*Clip follows: Online Settings.*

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
| **Quickplay** | Search, get matched, fight, see Results. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/dccd245da334556f7237942589d7b6be0d3239e4" autoplay muted loop playsinline controls></video><br>[Quickplay](media/ssc-032-opensmash-quickplay-2.mp4)<br>Watch: L3, OpenSmash, search, match, results. |
| **Battle Arenas** | Pick a public arena, join, step into the ring, fight. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0468f00cf8f2626a5f9774d6990c23667d00a707" autoplay muted loop playsinline controls></video><br>[Battle Arenas](media/ssc-032-opensmash-arenas-2.mp4)<br>Watch: create an arena, a friend joins, results. |

*The Online button, Quickplay and Battle Arenas clips are from a Nintendo Switch on OpenSmash Online.*

## OpenSmash extras

In **Online Settings** with **Service: OpenSmash**.

| What | How |
| --- | --- |
| Choose a region | **Region**: Auto, Europe, NA East or South America. |
| Play only friends | Set **Room** to **Private** and enter the same **Room Code** as your friends. Players with that code are matched with each other. |
| See rooms | **Browse Rooms** opens the public list, or your private lobby. |
| Mods | OpenSmash pairs only players whose mod lists match. Otherwise the button shows **Mods don't match**. |

### An arena with friends on OpenSmash

Searching by **Arena ID** does not work on OpenSmash: the game says that no arena was found. A shared **Room Code** does the same job.

| Step | What to do |
| --- | --- |
| 1 | Everybody: **Online Settings** → **Service: OpenSmash** → **Room: Private**, and type the same **Room Code**. Capitals count. |
| 2 | One player opens **Battle Arenas** and creates an arena. |
| 3 | The others open **Battle Arenas** and pick it from the list. The list shows only arenas made with your code. |
| 4 | To play with everybody again, set **Room** back to **Public**. |

[Clip: a Switch and a PC meet in an arena this way](media/v034-opensmash-arenas.mp4)

## When OpenSmash updates

OpenSmash's lobby checks two numbers, not the version: the **online level** and the **simulation number**. Players with different simulation numbers never meet.

| What changed | What SSC does |
| --- | --- |
| Neither number (0.6.5 to 0.6.8) | Nothing. You keep playing. |
| Only the online level | Reads the new level from OpenSmash's public GitHub releases, uses it and tries once more. |
| The simulation number too | Uses the new one as well and tells you once at the main menu that it is not tested with SSC yet. You can play, but your matches may desync until SSC is updated. |
| The message format | Keeps its own numbers. **Online** says **Update required** until you install a new SSC. |

This is the same for OpenSmash 0.7, 1.0 and every later version. Test versions are ignored. If SSC cannot find the numbers in a new version, it keeps the last ones.

SSC looks every two hours while OpenSmash is connected, and at once after **Update required**, at most once an hour. It sends no account data. You can [change the time, turn it off, keep the tested simulation number or enter the numbers yourself](SETTINGS.md#the-opensmash-version).

## Pando

Pando has Quickplay and Battle Arenas: list, join, join by Arena ID and create. [Sign in](SIGN-IN.md#sign-in) first; until you do, **Online** shows **No Pando account**.

*Clip follows: Pando on the Online button.*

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
