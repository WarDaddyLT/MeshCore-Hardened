"""Drive full USB companion binaries on an explicitly wired in-memory line.
No device discovery, radio control or flashing. Use only with FiveUsbRadio.
"""
import secrets
import time
import hashlib
from collections import Counter


def request(u, data, timeout=5):
    u.pump()
    start=len(u.app)
    u.send('A '+(b'<'+len(data).to_bytes(2,'little')+data).hex())
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        u.pump(.02)
        while start+1<len(u.app):
            hdr, body=u.app[start:start+2]
            start+=2
            if len(hdr)!=3 or hdr[0]!=62 or int.from_bytes(hdr[1:],'little')!=len(body):
                raise ValueError('bad USB frame')
            if body[0]<128:
                return body
    raise TimeoutError(u.s+' command '+str(data[0]))


def init(u,key,other,region,channel):
    for data,expected in [
        (bytes([22,12]),13),
        (bytes([1])+bytes(7)+b'Bench',5),
        (b'?'+region[1:].encode().ljust(31,b'\0')+hashlib.sha256(region.encode()).digest()[:16],0),
        (bytes([32,1])+b'lab'.ljust(32,b'\0')+channel,0),
        (bytes([9])+other+bytes([1,0,255])+bytes(64)+b'peer'.ljust(32,b'\0')+bytes(4),0)]:
        result=request(u,data)
        if result[0]!=expected or (expected==5 and result[4:36]!=key):
            raise ValueError(u.s+' setup command '+str(data[0])+' response '+str(result[0]))


def radio_counters(nodes, path):
    """Read the isolated drivers' actual send and receive counts, independent of routing."""
    for slot in path:
        node = nodes[slot]
        node.pump()
        node.lines.clear()
        node.send("ping")
    pending = set(path)
    counters = {}
    deadline = time.monotonic() + 5
    while pending and time.monotonic() < deadline:
        for slot in tuple(pending):
            node = nodes[slot]
            node.pump(.01)
            for line in node.lines:
                if line.startswith("!READY "):
                    _, clock, tx, rx = line.split()
                    counters[slot] = dict(epoch=int(clock), tx=int(tx), rx=int(rx))
                    pending.remove(slot)
                    break
    if pending:
        raise TimeoutError("Missing driver counters on " + ",".join(sorted(pending)))
    return counters


def verify_counts(path, cut, counts, before, after):
    """Use slot positions to check the host's independently constructed adjacency map."""
    boundary = (len(path) + 1) // 2
    for i, slot in enumerate(path):
        expected_rx = sum(counts.get(peer, 0) for j, peer in enumerate(path)
                          if abs(i - j) == 1 and not (cut and max(i, j) == boundary))
        if (after[slot]['rx'] - before[slot]['rx'] != expected_rx or
                after[slot]['tx'] - before[slot]['tx'] != counts.get(slot, 0)):
            return False
    return True


def run_case(nodes,path,key,kind,cut=False,*,sample=None):
    if kind not in ('flood','direct','group'):
        raise ValueError('unsupported message class')
    if len(path)<2 or len(set(path))!=len(path) or set(path)-nodes.keys():
        raise ValueError('invalid graph')
    sender,recipient=nodes[path[0]],nodes[path[-1]]
    edges=list(zip(path,path[1:]))
    split=len(edges)//2
    if cut: edges.pop(split)
    graph={s:[b for a,b in edges+[(b,a) for a,b in edges] if a==s] for s in path}
    for s in path:
        u=nodes[s]
        u.pump()
        u.tx.clear()
        u.app.clear()
        u.lines.clear()
    text=secrets.token_hex(5).encode() if sample is None else sample.encode('utf-8')
    group=kind=='group'
    timestamp=int(time.time()).to_bytes(4,'little')
    data=(bytes([3,0,1])+timestamp if group else bytes([2,0,0])+timestamp+key[:6])+text
    before=radio_counters(nodes,path)
    start=time.monotonic()
    sent=request(sender,data)
    result=dict(graph=graph,route=path,kind=kind,cut=cut,send_code=sent[0],deliveries=0,ack=False,
                text_bytes=len(text),codepoints=len(text.decode('utf-8')),
                before=before,events=[],counts=Counter(),status='FAIL')
    if sent[0]!=(0 if group else 6):
        result['reason']='application refused send'
        return result
    if not group:result['flood']=bool(sent[1])
    last=start
    while time.monotonic()-start<70:
        for s in path:
            u=nodes[s]
            u.pump()
            if '!ERR' in u.lines:raise RuntimeError('transport busy '+s)
            while u.tx:
                if len(result['events'])>=100:raise RuntimeError('event limit')
                frame=u.tx.pop(0)
                last=time.monotonic()
                # Only record the issue second for a pathless origin frame.
                # HopFrames.h encodes Single at +1 and fragmented time at +4.
                if s == path[0] and len(frame) >= 14 and frame[0] == 0x94 and not (frame[5] & 63):
                    offset = 7 if frame[6] == 3 else 10
                    result.setdefault('issued_utc', int.from_bytes(frame[offset:offset+4], 'little'))
                result['events'].append([s,len(frame),round((last-start)*1000)])
                result['counts'][s]+=1
                for target in graph[s]:
                    nodes[target].send('R '+frame.hex())
                time.sleep(.08)
        if time.monotonic()-last>8:break
        time.sleep(.01)
    else:
        result['reason']='deadline'
        return result
    if not group:
        result['ack']=any(len(p)==9 and p[0]==130 and p[1:5]==sent[2:6] for p in sender.app)
    for _ in range(16):
        item=request(recipient,b'\x0a')
        if item[0]==10:break
        if item[0] not in ((8,17) if group else (7,16)) or not item.rstrip(b'\0').endswith(text):
            raise RuntimeError('unexpected recipient queue item')
        result['deliveries']+=1
    else:raise RuntimeError('queue limit')
    evidence=set(result['counts'])
    if cut:
        ok=evidence==set(path[:split+1]) and not result['deliveries'] and not result['ack']
    else:
        ok=(set(path[:-1])<=evidence and result['deliveries']==1 and
            (group or (result['ack'] and result['flood']==(kind=='flood'))))
    result['after']=radio_counters(nodes,path)
    if not verify_counts(path,cut,result['counts'],before,result['after']):
        result['reason']='device counters disagree with observed graph traffic'
    elif ok:result['status']='PASS'
    else:result['reason']='forwarding, delivery or route confirmation mismatch'
    return result


class UsbNode:
    """One already pinned, open PySerial device running the isolated overlay."""

    def __init__(self, slot, port):
        self.s = slot
        self.dev = port
        self.buf = b''
        self.tx = []
        self.app = []
        self.lines = []

    def send(self, command):
        data = command.encode('ascii') + b'\n'
        if self.dev.write(data) != len(data):
            raise IOError(f'{self.s} short USB write')

    def pump(self, dt=0):
        end = time.monotonic() + dt
        while True:
            self.buf += self.dev.read_all()
            while b'\n' in self.buf:
                line, self.buf = self.buf.split(b'\n', 1)
                line = line.strip()
                if line.startswith(b'!TX '):
                    self.tx.append(bytes.fromhex(line[4:].decode('ascii')))
                elif line.startswith(b'!APP '):
                    self.app.append(bytes.fromhex(line[5:].decode('ascii')))
                elif line:
                    self.lines.append(line.decode(errors='replace'))
            if time.monotonic() >= end:
                return
            time.sleep(.005)
