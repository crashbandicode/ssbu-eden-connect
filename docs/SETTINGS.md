# Settings

You do not need to change anything. These are the files on the SD card that change how the plugin behaves. All are in `sd:/ultimate/smash-switch-connect/`.

[Back to the main page](../README.md)

## The settings file: `config.ini`

SSC creates the file on your first Pando visit, with the `[pando]` part. Add the `[opensmash]` part yourself if you want it.

```ini
[pando]
platform = auto

[opensmash]
version_check = off
```

| Section | Key | Values | What it does |
| --- | --- | --- | --- |
| `[pando]` | `platform` | `auto` (default), `switch`, `eden_desktop`, `eden_android` | Which system SSC tells Pando you play on. Read each time you enter Pando. |
| `[opensmash]` | `version_check` | `on` (default), `off` | Whether SSC looks up OpenSmash's newest version. Read before each look. |

## The OpenSmash version

`opensmash-version.txt` holds the newest OpenSmash version SSC knows, with its date and source. To enter one by hand, write these three lines and restart the game:

```ini
version=0.6.8
simulation=5
level=4
```

SSC uses it only for OpenSmash 0.6, from 0.6.5 on, with simulation number 5. Otherwise, or if the file has a mistake, it uses its built-in numbers. A newer OpenSmash release replaces your lines. Delete the file to start over. `events.log` has the numbers in use: `opensmash numbers version=... source=...`.

## Other files you can create

| File | What it does |
| --- | --- |
| `online-services.txt` with the line `gc-switch-off` | Turns off the **X + Y** hold that opens the service list. **L3** still works. Read when the game starts. |
| `online-services.txt` with other lines | Developer rows such as Eden NSO, Mock OpenSmash Online or your own servers. A file with a mistake in it is ignored. |
| `p2p-routing-off` (empty file) | Stops the plugin saving and reading the contacts it uses to find rooms faster. |
| `p2p-cold` (empty file) | Every room starts without the saved contacts, and none are saved. It wins over everything else. |
| `seal.id` | Made by SSC in an Eden that gives no console identifier, so your sign-in is kept. Leave it. |

Developer automation files are described in the [operating notes](OPERATING-NOTES.md).

## Files the plugin writes

| File | What is in it |
| --- | --- |
| `p2p-routing.bin` | Public network contacts that answered (address, port, node id; at most 1,696 bytes), so the next room starts faster. The SD card is not encrypted, so the file shows which contacts this console talked to. You can delete it. |
| `opensmash-version.txt` | [The OpenSmash version](#the-opensmash-version). No account data. |
| `last-host.txt` | The addresses, ports and menu choices you last used. |
| `pando/session.bin` | The sealed Pando sign-in. **Sign Out** in **Online Settings** removes it. |
| `opensmash/` | OpenSmash's saved sign-in and data. **Sign Out** removes the sign-in. |
