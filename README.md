# Smash Switch Connect

Play Super Smash Bros. Ultimate over the internet with friends: one player creates a room and reads out a short code, the others type it in. It works on a modded Nintendo Switch and in the Eden emulator, and can also switch the game's Online button to community online services.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/40c626e5c2b83dcdac2c3af3f6e090e652899035" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/ssc-030-four-players.mp4)

Watch: a Switch, two computers and a phone join one room by code, then fight.

**[Download Smash Switch Connect 0.3.1](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases/tag/v0.3.1)**

New in 0.3.1: an old room code is replaced while you wait, Pando sign-in needs only a phone, and matches can get a better connection through another player in your room.

## What you need

| You need | Original | Our fork (optional) |
| --- | --- | --- |
| A modded Nintendo Switch, or the Eden emulator | | |
| Super Smash Bros. Ultimate **13.0.5** | | |
| Skyline, which lets the game load plugins | [Skyline](https://github.com/skyline-dev/skyline/releases/latest) | [Skyline fork](https://github.com/crashbandicode/skyline): safer logging |
| ARCropolis (the menu needs it) | [ARCropolis](https://github.com/Raytwo/ARCropolis/releases/latest) | [4.1.4-patched.7](https://github.com/crashbandicode/ARCropolis/releases/tag/v4.1.4-patched.7): new installs start with update checks off |

## Install

1. Close Smash.
2. Copy `libsmash_switch_connect.nro` to this folder on your SD card: `atmosphere/contents/01006A800016E000/romfs/skyline/plugins/`
3. In Eden only: turn **Airplane Mode** off. It is on by default. [Where to find it](docs/INSTALL.md#eden-turn-off-airplane-mode).
4. Start Smash. The title screen shows `Smash Switch Connect Ver. 0.3.1`.

Upgrading, or coming from Eden Connect? [Read this first](docs/INSTALL.md).

## Ways to play

To open the plugin's menu: at the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**.

| I want to | What to press | Watch |
| --- | --- | --- |
| **Make a room for friends** | Menu → **Room by code** → **Create room**. Read out the code. [More](docs/ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/e6074c55a1860ed4ae9282e02f5836b51c97e5c2" autoplay muted loop playsinline controls></video><br>[Create a room](docs/media/v026-code-host.mp4)<br>Watch: the code appears. |
| **Join a friend's room** | Menu → **Room by code** → **Room code**, type it, then **Join**. [More](docs/ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/90a7a4dfcfe4c9a4c1c447c26c6cb024c55c1d1e" autoplay muted loop playsinline controls></video><br>[Join by code](docs/media/v026-code-join.mp4)<br>Watch: the code is typed in. |
| **Wait for late friends** | Stay in the waiting room. The new code is shown there. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/83d3d4d6d838316e3f93683ee2718bbb48635190" autoplay muted loop playsinline controls></video><br>[New code](docs/media/ssc-031-new-code.mp4)<br>Watch: the timer ends and a new code appears. |
| **Change online service** | Highlight **Online** and press **L3** (click the left stick). GameCube controller: hold **X + Y**. [More](docs/ONLINE-SERVICES.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c13f407c7947f1b735225c9744b0c6b859e90812" autoplay muted loop playsinline controls></video><br>[Online button](docs/media/v021-online-count.mp4)<br>Watch: the name and player count on **Online**. |
| **Find a random opponent** | Pick a service, then play **Quickplay** as usual. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/de042d786757c56cedd09fbcfd6f1332bb5dca4c" autoplay muted loop playsinline controls></video><br>[Quickplay](docs/media/v021-quickplay.mp4)<br>Watch: search, match, results. |
| **Join a public arena** | Pick a service, then open **Battle Arenas** as usual. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/935c3169a08235e66bbbda34c4007393c2e2f704" autoplay muted loop playsinline controls></video><br>[Battle Arenas](docs/media/v021-arena.mp4)<br>Watch: join an arena and fight. |
| **Join by address instead** | Menu → **Join Eden room**, **Host Eden room** or **OpenSmash**. [More](docs/ROOMS.md#rooms-by-address) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/fa481ad6cdb8a1895226b2e9b05679aceca6dfba" autoplay muted loop playsinline controls></video><br>[Address rooms](docs/media/v020-profiles.mp4)<br>Watch: the join and host screens. |

A room made by this plugin holds four players. You can also join a room made in Eden, which holds up to eight.

Players in a room automatically help carry each other's gameplay when that gives a better connection. This can use up to about 0.6 Mbit/s up and down.

Each community online service keeps its own save. Your Nintendo save is not written.

## Signing in

Pando and OpenSmash need an account. You sign in once, using your phone.
**[How to sign in, step by step](docs/SIGN-IN.md)**

## Common problems

| What you see | What to do |
| --- | --- |
| No version line on the title screen | Check the file is in the folder above, and that Skyline and ARCropolis work. |
| **Room not found. Check code and version.** | Ask for the current code. It changes every 5 minutes. |
| **Could not connect. Check code, version and network.** | Check the code. If it is right, your two internet connections cannot reach each other. |
| **No direct path to a player** | Try [a room by address](docs/ROOMS.md#rooms-by-address) with an opened router port. |
| **Update required** | Everyone needs the newest version. |
| **Room full** | Every place in the room is taken. |
| **Room closed** | The creator left. Make a new room. |
| **This room can't take new players anymore.** | Make a new room to add people. |
| **No Pando account** or **No OpenSmash account** | [Sign in](docs/SIGN-IN.md) first. |
| **Mods don't match** | OpenSmash only pairs players who use the same mods. |
| Pando or OpenSmash will not connect in Eden | Turn **Airplane Mode** off. |

## More

| Page | What is in it |
| --- | --- |
| [Install, upgrade, remove](docs/INSTALL.md) | Folders, upgrading, Eden settings |
| [Rooms](docs/ROOMS.md) | Codes, waiting, leaving, rooms by address |
| [Online services](docs/ONLINE-SERVICES.md) | Nintendo, Pando, OpenSmash |
| [Signing in](docs/SIGN-IN.md) | Every step on Switch and phone |
| [Settings](docs/SETTINGS.md) | Files you can change on the SD card |
| [Changes](CHANGELOG.md) · [Test results](VALIDATION.md) | What changed and what was tested |

For developers: [operating notes](docs/OPERATING-NOTES.md), [restrictions](docs/RESTRICTIONS.md), [decisions](docs/DECISIONS.md), [bridge state](docs/BRIDGE-STATE.md), [later optimizations](LATER-OPTIMIZATIONS.md). Build with `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo skyline build --release`. [MIT license](LICENSE). Developed with the assistance of AI.

## Which connections work

Not sure your internet connection will work with a friend's? [Which connections work](docs/CONNECTIONS.md).
