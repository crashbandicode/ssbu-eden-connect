# Settings

You do not need to change anything. These are the files on the SD card that change how the plugin behaves. All are in `sd:/ultimate/smash-switch-connect/`.

[Back to the main page](../README.md)

## The settings file: `config.ini`

It has one setting. SSC creates the file on your first Pando visit and reads it each time you enter Pando.

```ini
[pando]
platform = auto
```

| Section | Key | Values | What it does |
| --- | --- | --- | --- |
| `[pando]` | `platform` | `auto` (default), `switch`, `eden_desktop`, `eden_android` | Which system SSC tells Pando you play on. |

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
| `last-host.txt` | The addresses, ports and menu choices you last used. The line `refresh_code_button=` is the **Refresh code button** row: `l3` (default), `r3`, `l3+r3` or `off`. Read when the game starts. |
| `pando/session.bin` | The sealed Pando sign-in. **Sign Out** in **Online Settings** removes it. |
| `opensmash/` | OpenSmash's saved sign-in and data. **Sign Out** removes the sign-in. |
