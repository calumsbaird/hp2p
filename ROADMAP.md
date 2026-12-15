# Roadmap

Future goals. Nothing here is built yet; each needs a design before work starts.

## Billing past the rate limits

Let a group pay to go past a public instance's limits, without giving the server accounts or personal details.

Today the server knows only a hashed group id, devices with encrypted names, and request counts. That is enough to meter usage, not to charge anyone. The idea:

- **Bill per group, not per person.** When a group hits a limit, the page offers a Stripe Checkout tied to the group id. Stripe holds the email and card; hp2p stores only "this group is on plan X until date Y".
- **Meter what costs money.** That is mainly TURN relay bandwidth, and Worker relay bandwidth after it. Requests are cheap, so they are a poor thing to charge for. A daily TURN cost cap comes first, since it is the meter billing would build on.
- **Optional anonymity.** Prepaid codes or credits, redeemed by a group, for anyone who wants no link between a payment and a group.

Open questions: what a free group gets before it pays, what happens to a session in flight when a plan lapses, and whether a self-hosted instance gets billing at all (it should stay off by default).

## Mesh through group members

Let a group's members, small embedded devices included, relay for each other: a device with no internet hops over a local link (LAN, Bluetooth, Wi-Fi Direct) to a member that has internet, and on from there. It fits the path ladder as one more rung between direct and relayed.

Encryption stays end to end. A member that forwards sees only ciphertext, as the Worker relay and TURN do today, and the session keys stay between the two endpoints.

Open questions: which local links an embedded device can speak (it may not run the full iroh stack), how a member opts in to forwarding and how much it will carry, and how routes are found without a central server.
