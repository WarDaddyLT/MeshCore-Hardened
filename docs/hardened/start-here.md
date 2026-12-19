# First setup

If you want to exchange messages with existing MeshCore users, start in **Normal**. If you are joining a group that uses signed messages, ask its operator which mode and radio settings to use before changing your device. Installing the firmware alone does not enroll you.

## Choose a download

Match the exact board, revision, screen and connection in the [firmware catalog](firmware-catalog.md). A single board can have several builds. Choose by what the radio will do.

| What you want to do | Alpha 1 download | Look for in the filename |
| --- | --- | --- |
| Pair a handheld with a phone over Bluetooth | [Companion](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/companion-v0.1.0-alpha.1) | `companion_radio_ble` |
| Connect a radio to a computer over USB | [Companion](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/companion-v0.1.0-alpha.1) | `companion_radio_usb` |
| Forward other people’s messages | [Repeater](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/repeater-v0.1.0-alpha.1) | `repeater` or `Repeater` |
| Run a shared chat room | [Room server](https://github.com/WarDaddyLT/MeshCore-Hardened/releases/tag/room-server-v0.1.0-alpha.1) | `room_server` |

Before flashing, check [what has been tested](alpha-1-evidence.md), save your identity and settings privately and keep a recovery image. Choose the [file format](../release/ASSET_CONVENTIONS.md) for your board and installation method. Verify the file against the release’s `SHA256SUMS.txt`. Follow your board’s update procedure. An existing device may retain its previous mode.

## Use a handheld

1. Connect the [companion radio](operator-guide.md#set-up-bluetooth-and-usb-companions) to your phone or computer. Match the group’s radio settings, region and channel.
2. For Normal, leave signed messaging off and [try a message](#check-your-first-message).
3. For Protected or Secure, give the operator your **public** key so they can [approve your radio](how-to.md#add-a-client). Ask for the group’s network ID and named region. In Secure, verify the full public key of each repeater that will deliver messages to you.
4. [Set up your saved profile](how-to.md#set-up-my-client). On a configured Wio Tracker L1 Pro OLED, the [HARDENED page](how-to.md#turn-hardened-on-or-off-on-a-wio) switches that profile on or off.

## Run a repeater

1. [Configure the repeater](operator-guide.md#set-up-a-repeater) and [enroll an administrator](operator-guide.md#enroll-and-revoke-administrators). Check ordinary messaging in Normal.
2. If you want signed messages, [prepare local trust](mode-setup.md#prepare-local-trust) and approve each client that may enter the network here. Follow the [Protected](mode-setup.md#protected-with-local-trust) or [Secure](mode-setup.md#secure-with-local-trust) steps. For Secure, configure both directions of every intended relay link.
3. Test the return path and administrator access before mounting the device. **Alpha 1** supports [signed login and clock recovery](mode-setup.md#signed-multi-hop-recovery) over multiple hops. Changing the signed profile requires physical access. Plan for recovery if the clock loses time after a power outage.

## Host a room

Choose the standalone [room server setup](operator-guide.md#set-up-a-standalone-room-or-inspect-the-experimental-admin-room). Verify that a client can join and exchange room messages. [Relaying signed messages](mode-setup.md#room-server-relay) is a separate option.

## Check your first message

Ask another person to confirm the exact text of a new message and send a different reply. For signed channel messages, use at least one repeater, match the mode across the route and check that all clocks agree. A display showing **FORWARDED** confirms a relay action. Only the recipient can confirm receipt. If either direction fails, [check the route and clock](../faq.md#why-did-a-message-disappear).

## What does hop-by-hop trust mean?

Imagine Alice sends a message through two Secure repeaters to Ben. The first repeater approves Alice. The second approves the first repeater. Ben chooses to accept delivery from the second repeater and verifies Alice’s signature. Each operator maintains local approvals without a central list of all users. A signature identifies the signing key. It cannot prove the message is true or that the relay is honest.

## Terms you may see during setup

| Term | What to do |
| --- | --- |
| **Normal, Protected, Secure** | Choose one messaging mode for the route. [Compare the three modes](../faq.md#which-mode-do-i-need). |
| **Locked** | This is the repeater policy used by Secure. It is not a fourth mode. Confirm both `policy=locked` and `hop=secure` with `auth status`. |
| **F1** | An older system that shares a list of members. Skip [F1 migration](authenticated-flood.md) on a fresh setup. The handheld’s `F1 RESCUE` command opens the configuration console even for new profiles. |
| **Pin** | Save a verified public key and select it as trusted on your own device. A name alone is insufficient. |
| **CLI** | The command-line interface where you send one command at a time and read the reply. |
| **UTC** | A common time reference. Signed messages use timestamps, so an incorrect device clock can interrupt delivery. |
