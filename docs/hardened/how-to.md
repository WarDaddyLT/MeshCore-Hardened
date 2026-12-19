# Set up a handheld and approve a client

[First setup](start-here.md) · [Terms explained](start-here.md#terms-you-may-see-during-setup) · [Hardware evidence](alpha-1-evidence.md)

[Choose a mode](mode-setup.md) · [Set up a repeater](operator-guide.md#set-up-a-repeater) · [Clock recovery](mode-setup.md#signed-multi-hop-recovery)

## Add a client

1. Verify the owner’s full public key independently. The owner can read it with `auth key` in [USB Rescue](#set-up-my-client).
2. Open the first repeater’s CLI. Use its console or [direct administrator login](mode-setup.md#direct-fallback-and-usb) from within radio range. Alpha 1 supports signed login and clock sync over multiple hops. Trust edits require direct access.
3. Replace `<client-key>` with all 64 hexadecimal characters. Send `rules device client <client-key>`. Skip the write if already allowed. Review any existing deny before continuing.
4. For an approved but unlisted client, send each line separately.

```text
rules add allow client <client-key> local
rules device client <client-key>
```

Save the rule ID and check for `trust=allowed`. Repeat on each additional ingress repeater. For Secure, [approve incoming repeaters and pin the final relay](mode-setup.md#secure-with-local-trust). Test with a new message in each direction.

## Set up my client

If the right profile is already saved on your Wio, [use the menu](#turn-hardened-on-or-off-on-a-wio). Otherwise these steps apply to **your handheld**.

1. Ask the operator for the network ID, named region, radio settings and channel. Have them [approve your key](#add-a-client). For Secure, also verify the full public key of each final repeater.
2. Disconnect the app. Open the companion USB serial terminal at 115200 baud with carriage returns. Reboot and send `F1 RESCUE` before any app commands. Send `auth key`, `auth status` and `auth status 1`. Stop on a storage hold. If a profile already exists, follow [switching profiles](mode-setup.md#switching-between-profiles).
3. For a fresh client, replace the network ID with the operator’s 32 hex characters and replace `#bench` with the configured region.

```text
auth tx stock
auth rx stock
auth off
auth net <network-id>
auth scope #bench
```

Choose one profile below. Check every reply before continuing.

### Protected client

```text
auth hop protected
auth status
reboot
```

Before reboot, look for `hop=protected` and `tx=signed`. Protected messaging requires no relay pin. For signed OLED access checks, use the binding and pinning steps below, substituting `auth hop protected` for `auth hop secure` during setup.

### Secure client

Use a fresh 32-hex generation for each new local binding. Generate one on a computer with `openssl rand -hex 16`. Skip the bind line for an existing verified entry. Bind all desired relays before activation and pin each afterwards.

```text
auth bind repeater <relay-key> <generation>
auth hop secure
auth hop pin <relay-key>
auth list
auth status
reboot
```

Before reboot, verify `hop=secure`, `tx=signed` and the [pin mask](mode-setup.md#secure-with-local-trust) for your relay.

After either setup reconnect the app, check UTC, select the matching region and channel and exchange new messages through a repeater. Use the same profile along the entire route.

## Turn Hardened on or off on a Wio

On the Wio Tracker L1 Pro OLED, move one page right from **Home** to **HARDENED**. Press the center button, choose **Turn on** or **Turn off** with left or right, press center, select **Yes** and press center again. Check the header. Turning on restores the saved profile. Turning off selects ordinary messaging.

Use **Next repeater** and **Check access** for a configured, pinned relay. **ALLOWED** reports authorization. **FORWARDED** reports a relay action. Only the recipient can confirm receipt. **NO REPLY** leaves access unknown. See [OLED controls](mode-setup.md#wio-oled-controls).
