# Changelog

Earlier versions are described on their [release pages](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases).

## v0.3.0

- Rooms by code hold more players, gameplay goes straight between players where their networks allow it, and Pando joins Nintendo and OpenSmash as an online service.
- The title screen shows SSC's version as a line under ARCropolis's.

## v0.2.8

- After an online match, a player saw a communication error and could not use Online again until restarting Smash. We fixed a missed network close that could keep Online unavailable. The cause of the communication error is still unknown.
- No feature changes. v0.2.7 and v0.2.8 players can share a room.

## v0.2.7

- Fixes a memory error. Each time the plugin created a thread or a condition variable (which threads use to wait for each other), it wrote past the end of the memory it had reserved. This could cause rare random crashes. The plugin is now built with a corrected standard library.
- No feature or behaviour changes. v0.2.6 and v0.2.7 players can share a room.
