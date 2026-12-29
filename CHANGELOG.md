# Changelog

Earlier versions are described on their [release pages](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases).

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
