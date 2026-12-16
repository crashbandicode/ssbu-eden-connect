# Room and UI restrictions

| ID | Player-visible behavior | Authority |
| --- | --- | --- |
| LW-SCOPE | Submit arms a selection for deliberate Local Wireless entry. Other destinations discard it. Online rejects Join and Host. | Wi-Fi safety and entry rulings, 2026-12-13 00:36 and 01:43 UTC |
| NATIVE-GUARD | Unsupported game code or layout leaves native behavior in control. A missing required import makes its role unavailable. | Host import ruling, 2026-12-12 21:36 UTC and approved phase 4 plan |
| KEYBOARD | Entry uses the native software keyboard. If its worker or applet cannot open, the form reports the failure and preserves the field. | Normal keyboard path ruling, 2026-12-12 23:50 UTC |
| PRIVATE-MIGRATION | Losing the upstream host ends the local match room. Private LDN migration is unavailable in Eden rooms. | Post-match host-loss ruling, 2026-12-13 |
| ROOM-ADMISSION | Join reports the room host's admission decision, including a ban. | Accepted private room protocol plan and phase 1 admission proof |
| OFFICIAL-OFFLINE | Account sign-in remains separate from joining a private regional lobby. Only the explicit emulator command exposes the short-lived launcher link file; it and both callback filenames are removed at boot, on exit and on Sign out. The normal menu uses the LAN page. | Official rooms order and Eden sign-in ruling, 2026-12-14 22:47 UTC |
| CODED-RELAY | An explicit private regional join requires a signed-in Local Wireless visit, secure nonce, current clock, valid ticket, the loader’s current mod declaration and a working socket. Honor relay refusals. | Operator’s v0.2.0 official rooms order, 2026-12-14; NETPLAY-SPEC Route C and v0.6.0 coded admission. |
| ACCOUNT-STORAGE | SD persistence requires an authenticated record bound to the title’s pseudo-device ID. If that ID is unavailable the account is kept in RAM for this boot. | 2026-12-14 22:13Z ruling and 22:52Z A2 return |
| INTERNAL-ONLINE | Private native boots require the provider-neutral isolated-online marker, provisioned before either private store. Startup reads only marker metadata and closes native Online until explicit selection. Private native entry requires the selected identity, sockets and exactly one matching save owner. | tr-primary-4, 2026-12-14 23:09Z |
| REGIONAL-QUICKPLAY | Private Quickplay uses the signed-in regional provider. Without its current account, clock-validated ticket or installation, the dashboard reports the failure and keeps private admission closed. | tr-primary-4, 2026-12-16 00:06Z, signed-in regional provider and fail-closed Quickplay route. |
