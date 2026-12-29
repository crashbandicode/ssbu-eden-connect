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
| `online-services.txt` with the line `gc-switch-off` | Turns off the **X + Y** hold that changes online service. **L3** still works. Read when the game starts. |
| `online-services.txt` with other lines | Developer rows such as Eden NSO, Mock OpenSmash Online or your own servers. A file with a mistake in it is ignored. |
| `p2p-routing-off` (empty file) | Stops the plugin saving and reading the contacts it uses to find rooms faster. |
| `p2p-cold` (empty file) | Every room starts without the saved contacts, and none are saved. It wins over everything else. |
| `account.txt` | Optional. Fills the **Email** and **Password** fields of the **Account** menu. The phone [sign-in](SIGN-IN.md) does not use them. |

Developer automation files are described in the [operating notes](OPERATING-NOTES.md).

## Files the plugin writes

| File | What is in it |
| --- | --- |
| `p2p-routing.bin` | Public network contacts that answered (address, port, node id; at most 1,696 bytes), so the next room starts faster. The SD card is not encrypted, so the file shows which contacts this console talked to. You can delete it. |
| `last-host.txt` | The addresses and ports you last used. |
| `pando/session.bin` | The sealed Pando sign-in. **Sign out** on the Pando page removes it. |
| `opensmash/` | OpenSmash's saved sign-in and data. **Sign out** removes the sign-in. |

## The Account fields

The **Account** menu also has **Email** and a masked **Password**, typed with the Switch keyboard. Rooms need no account. The menu shows only whether the fields are set.

To fill them from a file instead, create `account.txt` with these two lines and replace the placeholders.

```text
email=<your email>
password=<your password>
```

The file is plain text on the SD card. To keep your details off the card, use the Account screen instead. In Eden, applet debug logging can record what you type.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c4c19d241a2c0963f6732cf2df2a55e8ded73be0" autoplay muted loop playsinline controls></video><br>[Account fields](media/v020-account.mp4)

Watch: the password is hidden. This is an older version of the screen, with an example address.
