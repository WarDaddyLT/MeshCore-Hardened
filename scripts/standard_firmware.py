"""PlatformIO pre-script shared by every standard firmware architecture."""
Import("env")

name = env["PIOENV"].lower()
roles = ("_companion_radio_ble", "_companion_radio_usb", "_repeater", "_room_server")
if any(name.endswith(role) or role + "_" in name for role in roles):
    flags = ["-DMESHCORE_AUTH_FLOOD"]
    if env.PioPlatform().name in ("nordicnrf52", "ststm32"):
        flags.append("-Wl,--wrap=lfs_format")
    if env.PioPlatform().name == "ststm32":
        flags.extend(["-DMESHCORE_SMALL_ED25519", "-flto"])
    env.Append(BUILD_FLAGS=flags)
