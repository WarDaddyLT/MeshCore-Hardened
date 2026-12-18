"""Direct admin recovery test for an isolated, preconfigured USB pair.

Clients use the stock binary commands. Only the two attached USB radio
doubles exchange packets. The caller manages ACLs, resets and client mode.
"""
import time

from five_app_matrix import radio_counters, request


def exchange(client, relay, data):
    nodes = {client.s: client, relay.s: relay}
    for node in nodes.values():
        node.pump()
        node.tx.clear()
        node.app.clear()
        node.lines.clear()
    before = radio_counters(nodes, nodes)
    sent = request(client, data)
    if sent[:2] != bytes([6, 0]):
        raise RuntimeError('client did not select a direct send')
    start = time.monotonic()
    counts = {slot: 0 for slot in nodes}
    expect_path = False
    while time.monotonic() - start < 12:
        for sender, receiver in ((client, relay), (relay, client)):
            sender.pump()
            if '!ERR' in sender.lines or '!BOOT' in sender.lines:
                raise RuntimeError('transport failure or reboot')
            while sender.tx:
                frame = sender.tx.pop(0)
                kind = frame[0] >> 2 & 15
                direct = bool(frame[0] & 2)
                if sender is client and counts[client.s] == 1 and expect_path and direct and kind == 8:
                    # BaseChatMesh sends one reciprocal PATH three seconds after
                    # a flooded response. Finish it before starting another command.
                    expect_path = False
                elif counts[sender.s] or kind not in (1, 2, 7, 8):
                    raise RuntimeError('unexpected traffic during exchange')
                elif sender is relay:
                    expect_path = not direct and kind in (1, 8)
                counts[sender.s] += 1
                time.sleep(.28)
                receiver.send('R ' + frame.hex())
        if counts[relay.s] and not expect_path:
            time.sleep(.4)
            break
        time.sleep(.02)
    after = radio_counters(nodes, nodes)
    for sender, receiver in ((client, relay), (relay, client)):
        if (after[sender.s]['tx'] - before[sender.s]['tx'] != counts[sender.s] or
                after[receiver.s]['rx'] - before[receiver.s]['rx'] != counts[sender.s]):
            raise RuntimeError('driver counters disagree with direct transport')
    if expect_path or counts[client.s] not in (1, 2):
        raise RuntimeError('missing client request or reciprocal path')
    return dict(before=before, after=after, tx=counts)


def exercise(client, relay, key):
    """Require a reset clock, authenticated login, a CLI reply and RTC readback."""
    login = exchange(client, relay, bytes([26]) + key)
    if not any(frame.startswith(bytes([0x85, 1]) + key[:6]) for frame in client.app):
        raise RuntimeError('no administrator login confirmation')
    if not 1715770351 <= login['after'][relay.s]['epoch'] < 1715773951:
        raise RuntimeError('expected fallback epoch after login')
    sync = exchange(client, relay, bytes([2, 3, 0]) + bytes(4) + key[:6] + b'clock sync')
    reply = request(client, b'\x0a')
    if reply[0] not in (7, 16) or b'OK - clock set' not in reply:
        raise RuntimeError('missing clock confirmation')
    after = sync['after']
    if abs(after[relay.s]['epoch'] - after[client.s]['epoch']) > 2:
        raise RuntimeError('repeater failed to adopt administrator time')
    return dict(login=login, sync=sync, status='PASS')


def multihop(nodes, path, key, *, login=False, denied=False, explicit=False):
    """Clock-only chain on prepared RF-disabled applications. Never record frames."""
    if len(set(path)) != len(path) or not 3 <= len(path) <= 10 or len(key) != 32:
        raise ValueError('Expected an isolated chain with one or more forwarding relays')
    client = nodes[path[0]]
    for slot in path:
        node = nodes[slot]
        node.pump()
        node.tx.clear()
        node.app.clear()
        node.lines.clear()
    before = radio_counters(nodes, path)
    cmd = b'clock sync signed' if explicit else b'clock sync'
    data = bytes([26]) + key if login else bytes([2, 3, 0]) + bytes(4) + key[:6] + cmd
    sent = request(client, data)
    if sent[:2] != bytes([6, 1]):
        raise RuntimeError('companion refused signed management request')
    stages = [5, 6] if login else [1, 2, 3, 4]
    expected = [(s, stage, hop) for stage in stages[:1 if denied else None]
                for hop, s in enumerate((path if stage % 2 else path[::-1])[:-1])]
    observed = []
    deadline = time.monotonic() + 65
    quiet = None
    while time.monotonic() < deadline:
        for i, slot in enumerate(path):
            node = nodes[slot]
            node.pump()
            if '!ERR' in node.lines or '!BOOT' in node.lines:
                raise RuntimeError('USB driver error or reset')
            while node.tx:
                raw = node.tx.pop(0)
                if len(raw) != 254 or raw[0] != 0xac or raw[5]:
                    raise RuntimeError('unexpected traffic during signed recovery')
                observed.append((slot, raw[6], raw[157]))
                if observed != expected[:len(observed)]:
                    raise RuntimeError(f'unexpected forwarding sequence {observed}')
                time.sleep(.31)  # let the USB radio complete its simulated send
                for other in path[max(0, i-1):i+2]:
                    if slot != other:
                        nodes[other].send('R ' + raw.hex())
                if observed == expected:
                    quiet = time.monotonic()
        if quiet and time.monotonic() - quiet > (6 if denied else 1):
            break
        time.sleep(.02)
    if not quiet:
        raise TimeoutError(f'incomplete signed clock exchange {observed}')
    after = radio_counters(nodes, path)
    for i, slot in enumerate(path):
        tx = sum(s == slot for s, _, _ in observed)
        rx = sum(abs(path.index(s)-i) == 1 for s, _, _ in observed)
        if after[slot]['tx'] - before[slot]['tx'] != tx or after[slot]['rx'] - before[slot]['rx'] != rx:
            raise RuntimeError('counter mismatch on ' + slot)
    success = any(f.startswith(bytes([0x85, 1]) + key[:6]) for f in client.app)
    if not login:
        reply = request(client, b'\x0a')
        success = reply[0] in (7, 16) and b'OK - clock set UTC ' in reply
    if success == denied:
        raise RuntimeError('unexpected application result')
    if not denied and not login and abs(after[path[-1]]['epoch'] - after[path[0]]['epoch']) > 5:
        raise RuntimeError('clock outside signed lead tolerance')
    return dict(before=before, after=after, route=path, events=observed, login=login,
                denied=denied, confirmed=success, status='PASS')
