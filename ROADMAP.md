# Roadmap

Future goals for the library. Nothing here is built yet; each needs a design before work starts. Where each current goal stands is in [INTENT.md](INTENT.md#status).

Plans for one deployment (its rate limits, whether it charges) belong with that deployment's config, not here.

## Mesh through group members

Let a group's members, small embedded devices included, relay for each other: a device with no internet hops over a local link (LAN, Bluetooth, Wi-Fi Direct) to a member that has internet, and on from there. It fits the path ladder as one more rung between direct and relayed.

Encryption stays end to end. A member that forwards sees only ciphertext, as the Worker relay and TURN do today, and the session keys stay between the two endpoints.

Open questions: which local links an embedded device can speak (it may not run the full iroh stack), how a member opts in to forwarding and how much it will carry, and how routes are found without a central server.
