"""PlatformIO pre-script shared by every standard firmware architecture."""
Import("env")

name = env["PIOENV"].lower()
roles = ("_companion_radio_ble", "_companion_radio_usb", "_repeater", "_room_server")
if any(name.endswith(role) or role + "_" in name for role in roles):
    # Compile hop support into standard images. Activation remains a local choice.
    flags = ["-DMESHCORE_AUTH_FLOOD", "-DMESHCORE_HOP"]
    if env.PioPlatform().name in ("nordicnrf52", "ststm32"):
        flags.append("-Wl,--wrap=lfs_format")
    if env.PioPlatform().name == "ststm32":
        flags.extend(["-DMESHCORE_SMALL_ED25519", "-flto"])
    env.Append(BUILD_FLAGS=flags)
