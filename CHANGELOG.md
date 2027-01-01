# Changelog

Earlier versions are described on their [release pages](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases).

## v0.3.4

- **A new host takes over.** When the creator of a room by code leaves, another player becomes the host and the others keep the room. It does not matter whether the creator leaves a Smash lobby or goes from the Rooms List to the main menu. The creator does not have to wait: the hand-over finishes in the background. A running match still ends when its host leaves.
- **After a lost Smash lobby you are straight back in the Rooms List of the same room.** The new host sees the code there and chooses **Create a Room**. If the way back fails, the main menu opens and the Switch keeps its place for 60 seconds: open **Local Wireless** to return.
- The room closes for everyone if five or more players stay and only Switches could take it over. A room can change its host any number of times. From the second change on, everyone in it needs 0.3.4, in Eden too; otherwise it closes.
- A single lost packet no longer stops a change of the host, and no longer leaves one of the players behind.
- When somebody joined or the host changed on a network that loses packets, two players could stop seeing each other's game. They no longer do.
- **A second volunteer steps in** when the one that carries your connection drops, also during a match.
- **A join you cancel, or one that fails, brings you back to Smash Switch Connect** on the main menu, with the code you typed. Before, you ended in an empty Rooms List.
- **New code at once.** The host presses **L3** on the Rooms List or in the waiting room (GameCube controller: hold **X + Y**). The screen says so under the code. **Refresh code button** in the menu changes it to **R3**, **L3+R3** or **Off**. The old code works for 60 more seconds, or until you ask for another one.
- **Offline play always uses your own save.** While OpenSmash or Pando was connected at the main menu, or after you came back from it, the game used that service's save. What it saved in an offline mode then went there and was missing from your own save. SSC now lends the service's save only while you are in that service's **Online**.
- Your own save was not damaged. What went to a service's save before this version stays there; it is not moved back.
- The Online tile no longer stays on **Parking and switching...** after you leave **Online** and change a setting.
- After a new sign-in the tile no longer says that there is no account.
- **The host sees a room code only while others can find the room.** If your network goes away, the line says **Players can't find the room. Reconnecting…** after about five seconds. The code comes back by itself.
- **A match that fails to start no longer costs you the room.** After **A communication error has occurred.**, **Close** counted as leaving: a guest left the room by code, and a host that had taken the room over closed it for everyone. Now everybody stays in it.
- A network error no longer closes a room. In Eden on Windows, one refused packet could do that.
- If the chosen Online service goes away while you are in Online, choosing the same service again brings it back. Before, the tile stayed at **Closing** until you chose another service first.
- After an OpenSmash update SSC looks up the new numbers by itself, so most updates need no new SSC, also when OpenSmash goes to 0.7 or 1.0. If the update can change how fights are computed, SSC tells you once at the main menu: you can play, but your matches may desync until SSC is updated. If OpenSmash changed more than that, the tile still says **Update required**. [How it works](docs/ONLINE-SERVICES.md#when-opensmash-updates)
- **The same code still works at home after the host changes its network**, for example from Wi-Fi to cable. Before, a player in the same home often could not find the room any more. Players already in the room have to join again.
- **Room codes connect through more home routers.** Some routers, for example with a console set as "exposed host" or "DMZ", let nobody join a room hosted behind them. The player who joins needs this version.
- Two consoles or emulators at home no longer use the same network port for a room.
- **Room codes at home need an internet connection now.** SSC no longer searches the home network by itself; it finds the other player by the code alone. This takes a few seconds instead of an instant.
- **Everybody in a room should update.** A player on SSC 0.3.3 or older often loses the room when the host changes, and an Eden before 0.3.4 cannot take over a room made here.
- In an emulator, the message **No network. Turn off Airplane or Offline mode.** now also says where Eden's **Airplane Mode** is, on a PC and on Android.
- The log on the SD card now keeps a whole evening. When `events.log` is full it becomes `events.previous.log`; please send both if you report a problem.

## v0.3.3

- **Sign Out** now also ends the sign-in at Pando or OpenSmash. Before, it stayed open there. A sign-in you cancel no longer stays open there either.
- **Sign Out** and the other rows of **Online Settings** now work while a service is connected at the main menu. Before, a press did nothing.
- A temporary error, for example a failed read of the saved sign-in, no longer makes SSC forget it.
- Smash no longer crashes when you leave Local Wireless with an SSC room open. This only happened where ozone loads the plugins, for example in Jadyx; Skyline was not affected.
- If a sign-in page cannot open because there is no network, SSC says **No network. Turn off Airplane or Offline mode.** instead of **Pando sign-in ended**.
- If Pando does not let your account play online, SSC shows Pando's own message with the reason. It comes up by itself on the main menu; you do not have to press **Online** first.
- Known problem: if you enter **Online**, go back and then change a setting in **Online Settings**, the Online tile can stay on **Parking and switching...**. Open the service list with **L3** and choose your service again.

## v0.3.2

- Works with OpenSmash 0.6.4 and newer. The first 0.3.2 file, from December 30, can no longer enter OpenSmash Online; if you have it, download 0.3.2 again.
- When a direct join is blocked, another player in the room or a volunteer passes your request on and carries your connection. The creator still decides who gets in. The new player, the creator and whoever is in between need 0.3.2.
- New setting **Volunteering**, off by default. Volunteering lets you carry another room’s connection. Your device can see both network addresses and the timing and sizes of packets. It cannot read the room code or gameplay or access the keys that protect it.
- New menu: **Connect by** Room Code or IP Address, and **Online Settings**. Rooms by address hold eight. The Email and Password fields are gone.
- While SSC looks for the room of a code, the black screen says **Searching for room**.
- A player who leaves a room now frees the seat at once, unless someone else carries that player's connection.
- **L3** on **Online** (GameCube: hold **X + Y**) opens a list of services instead of switching one step at a time.
- Your chosen service is remembered after a restart and never changes to Nintendo by itself.
- Sign-in moved to **Online Settings**; the QR code shows on the main menu.
- You stay signed in after a restart, in Eden too.
- A wrong console date is now named in the sign-in message.

## v0.3.1

- Fixed on December 29: if you were disconnected from a battle on one online service and then switched to another without restarting Smash, that disconnect could be recorded on the second service too. If you downloaded this version before this fix, download it again.
- The room code now renews by itself while you wait in the lobby, and the new code is shown there.
- Players in a room automatically help carry each other's gameplay when that gives a better connection. This can use up to about 0.6 Mbit/s up and down.
- Pando sign-in needs only a phone: scan the QR code, sign in to Pando, and paste the address the phone ends on into the page. The PC helper is gone, and the files it left are deleted at the next Pando Sign in or Sign out.

## v0.3.0

- Fixed on December 29: if you were disconnected from a battle on one online service and then switched to another without restarting Smash, that disconnect could be recorded on the second service too. If you downloaded this version before this fix, download it again.
- Rooms made here hold four players. You can also join an Eden room of up to eight, so SSC and Eden players can play together. Everyone in a room needs 0.3.0.
- Gameplay goes straight between two players who can connect directly.
- Two players in the same house can connect directly, even when the room's creator is somewhere else.
- For two players who cannot connect directly, another guest can carry the game if they turned on **Let other players in this room connect through me**. Otherwise the room creator does.
- A direct connection that is lost is tried again, and play goes back to it when it works.
- Pando is a third online service, next to Nintendo and OpenSmash.
- Pando has Quickplay and Battle Arenas, and the Online card shows how many are playing.
- SSC tells Pando whether you play on a Switch, Eden desktop or Eden Android. You can override this in `sd:/ultimate/smash-switch-connect/config.ini`.
- The title screen shows SSC's version as a line under ARCropolis's.
- If the game froze for a few seconds with the Rooms List open, the search could stop at **A communication error has occurred.** The search now goes on.
- The Nintendo row no longer shows **Online state unclear** all the time only because Pando could not be looked up. It shows it when a press of **Online** was turned away, and SSC keeps checking at the main menu.
- After an Eden host hands the room over, an SSC player's messages reach the new host again.
- Keeps the 0.2.8 fix for a missed network close that could keep Online unavailable.

## v0.2.8

- After an online match, a player saw a communication error and could not use Online again until restarting Smash. We fixed a missed network close that could keep Online unavailable. The cause of the communication error is still unknown.
- No feature changes. v0.2.7 and v0.2.8 players can share a room.

## v0.2.7

- Fixes a memory error. Each time the plugin created a thread or a condition variable (which threads use to wait for each other), it wrote past the end of the memory it had reserved. This could cause rare random crashes. The plugin is now built with a corrected standard library.
- No feature or behaviour changes. v0.2.6 and v0.2.7 players can share a room.
