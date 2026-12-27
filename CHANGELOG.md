# Changelog

Earlier versions are described on their [release pages](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases).

## v0.2.8

- Fixes Online staying unusable until a restart. A player on a Switch got a communication error on the results screen after a normal Nintendo quickplay match, and from then on Online could not be used until the console was restarted. We found one cause of the second part: when the game closed a network connection while another of its threads was still using it, the plugin did not close it and from then on treated the whole Nintendo connection as untrusted. The plugin now always makes the game's close, and an untrusted connection no longer stops the service in use; it only blocks switching to another service. Whether the communication error itself came from this is not confirmed.
- No feature changes. v0.2.7 and v0.2.8 players can share a room.

## v0.2.7

- Fixes a memory error. Each time the plugin created a thread or a condition variable (which threads use to wait for each other), it wrote past the end of the memory it had reserved. This could cause rare random crashes. The plugin is now built with a corrected standard library.
- No feature or behaviour changes. v0.2.6 and v0.2.7 players can share a room.
