# Install, upgrade, remove

[Back to the main page](../README.md)

You need Super Smash Bros. Ultimate **13.0.5** on a modded Nintendo Switch or in the Eden emulator, plus these.

| You need | Original | Our fork (optional) |
| --- | --- | --- |
| Skyline, which lets the game load plugins | [Skyline](https://github.com/skyline-dev/skyline/releases/latest) | [Skyline fork](https://github.com/crashbandicode/skyline): protects the log when several parts write at once |
| ARCropolis (the menu needs it) | [ARCropolis](https://github.com/Raytwo/ARCropolis/releases/latest) | [4.1.4-patched.8](https://github.com/crashbandicode/ARCropolis/releases/tag/v4.1.4-patched.8): new installs start with update checks off |

On a Switch, tested with firmware [23.6.0](https://en-americas-support.nintendo.com/app/answers/detail/a_id/22525) and Atmosphère [1.12.3](https://github.com/Atmosphere-NX/Atmosphere/releases/latest).

## Install

| Step | What to do |
| --- | --- |
| 1 | Close Smash. |
| 2 | Download `libsmash_switch_connect.nro` from the [0.3.4 release page](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases/tag/v0.3.4). |
| 3 | Copy it to the folder below. |
| 4 | Start Smash. The title screen shows `Smash Switch Connect Ver. <version>` under the game's and ARCropolis's versions. |

```text
atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libsmash_switch_connect.nro
```

## Upgrade

| Coming from | What to do |
| --- | --- |
| An older Smash Switch Connect | Close Smash and replace the file. If an old copy of the plugin is still there, the old one stays active: delete it and restart. |
| Eden Connect | Close Smash, delete `libssbu_eden_connect.nro`, then install `libsmash_switch_connect.nro`. Your last join address, join port and host port carry over. |
| Smash Switch Connect 0.3.3 or 0.3.2 | Replace the file, and ask the people you play with to update too. A player on an older version can lose the room when the host changes. |
| Smash Switch Connect 0.3.1 or 0.3.0 | Replace the file. The menu is new: see [Rooms](ROOMS.md) and [Signing in](SIGN-IN.md). |

Keep your original settings folder in case you want to go back.

## Remove

Close Smash and delete the file.

## Eden: Airplane Mode

Eden 0.3.1 and newer start with it off; older Eden builds start with it on. While it is on, Pando and OpenSmash Online cannot connect. If you turned it on, turn it off.

| Eden on | Where |
| --- | --- |
| PC | **Emulation → Configure... → System → Network → Enable Airplane Mode** |
| Android | **Settings → Advanced settings → Applets → Airplane Mode** |

In Jadyx on Xbox and similar Eden ports, the setting is called **Offline mode**. It must be off too.

In an emulator, SSC names both places when a sign-in page cannot open without a network.

## Build it yourself

Developers: `cargo test`, `cargo clippy --all-targets -- -D warnings`, then `cargo skyline build --release`.
