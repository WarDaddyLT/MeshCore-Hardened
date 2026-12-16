"""Run from repo root with pio on PATH after building Wio BLE, Heltec Wireless Tracker repeater and T-Echo Card repeater.
Captures HardenedSplash.h on host. Panel transforms model the named drivers.
"""
import base64
import html
import json
import math
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile
import zlib

UI = Path('src/helpers/ui')
OUT = Path('out/splash-previews')
LIB = Path('.pio/libdeps')
GFX = next(LIB.glob('WioTrackerL1_companion_radio_ble/Adafruit GFX Library*/glcdfont.c')).parent
VERSION = re.search(r'`(v\d+\.\d+\.\d+[^\x60]*)`', Path('RELEASE.md').read_text())[1]


def array(path, marker):
    body = path.read_text().split(marker, 1)[1].split('}', 1)[0]
    return bytes(int(s, 16) for s in re.findall(r'0x[\da-fA-F]+', re.sub('//.*', '', body)))


classic = array(GFX/'glcdfont.c', 'PROGMEM = {')
tft = array(LIB/'Heltec_Wireless_Tracker_repeater/TFT_eSPI/Fonts/glcdfont.c', 'PROGMEM = {')
nvfont = array(UI/'NV3001BDisplay.cpp', 'font5x7[] PROGMEM = {')
arial = array(UI/'OLEDDisplayFonts.cpp', 'ArialMT_Plain_16[] PROGMEM = {')
sans = GFX/'Fonts/FreeSans9pt7b.h'
bits = array(sans, 'Bitmaps[] PROGMEM = {')
metrics = [list(map(int, re.findall(r'-?\d+', s))) for s in
           re.findall(r'\{([^{}]+)\}', sans.read_text().split('Glyphs[] PROGMEM = {')[1].split('};')[0])]


def compile_capture(tmp):
    sp.check_call(['c++', '-std=c++17', '-I'+str(UI), 'scripts/hil/splash_capture.cpp', '-o', tmp/'capture'])
    lib = LIB/'LilyGo_T-Echo_Card_repeater/U8g2/src/clib'
    files = ['u8g2_'+s for s in 'd_setup d_memory setup font fonts buffer hvline ll_hvline intersection'.split()]
    files += ['u8x8_'+s for s in 'd_ssd1306_72x40 cad setup display byte gpio 8x8'.split()]
    gc = '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections'
    sp.check_call(['cc', '-ffunction-sections', '-fdata-sections', gc, '-I'+str(lib),
                   'scripts/hil/splash_tiny.c', *(lib/(f+'.c') for f in files), '-o', tmp/'tiny'])


def png(w, h, points, light):
    def chunk(name, data):
        return struct.pack('>I', len(data))+name+data+struct.pack('>I', zlib.crc32(name+data))
    rows = [bytearray([0]+[255*light]*w) for _ in range(h)]
    for x, y in points:
        if 0 <= x < w and 0 <= y < h:
            rows[y][x+1] = 255*(not light)
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 0, 0, 0, 0))
            +chunk(b'IDAT', zlib.compress(b''.join(rows)))+chunk(b'IEND', b''))


def text_pixels(name, text):
    pts = set()
    x = 0
    for ch in map(ord, text):
        if name.startswith('Gx'):
            start, w, h, advance, dx, dy = metrics[ch-32]
            pts.update((x+dx+i%w, dy+i//w) for i in range(w*h) if bits[start+i//8] & (128 >> (i%8)))
            x += advance
        elif name.startswith('ST7789-'):
            i = 4+(ch-32)*4
            a, b, size, advance = arial[i:i+4]
            start = 4+4*arial[3]+256*a+b
            pts.update((x+i//3, 8*(i%3)+j) for i in range(size) for j in range(8)
                       if arial[start+i] & (1 << j))
            x += advance
        else:
            nv = name == 'NV3001B'
            font = nvfont if nv else tft if name == 'ST7735' else classic
            dx, dy = (2, 2) if name == 'ST7789LCD' else (1, 2 if nv else 1)
            pts.update((x+i, j) for i in range(5*dx) for j in range(8*dy)
                       if font[5*(ch-32*nv)+i//dx] & (1 << (j//dy)))
            x += 6*dx
    if name.startswith('Gx'):
        left, right = bounds(pts)[0]
        x = right-left+2
    return pts, x


def bounds(pts):
    return [(min(axis), max(axis)) for axis in zip(*pts)]


# Panel width, height, logical width, height, scale X, scale Y, white background.
panels = {
    'SSD1306': (128,64,128,64,1,1,False), 'SH1106': (128,64,128,64,1,1,False),
    'SH1107': (128,128,128,128,1,1,False), 'U8g2': (72,40,72,40,1,1,False),
    'E213': (250,122,250,122,1,1,True), 'E290': (296,128,296,128,1,1,True),
    'Gx-150_BN': (200,200,128,128,1.5625,1.5625,True),
    'Gx-154_D67': (200,200,128,128,1.5625,1.5625,True),
    'Gx-122_T61': (192,176,128,128,1.5,2,True),
    'Gx-213_B74': (250,122,128,128,1.953125,1.28,True),
    'ST7735': (160,80,128,64,1.25,1.25,True),
    'ST7789-T114': (240,135,128,64,1.875,2.109375,False),
    'ST7789-T190': (320,170,128,64,2.5,2.65625,False),
    'ST7789-M9': (320,240,128,64,2.5,3.75,False),
    'ST7789LCD': (320,240,128,64,2.5,3.75,True),
    'NV3001B': (220,128,128,64,220/128,2,True),
}


def raster(source, x, y, sx, sy):
    pixels = set()
    for i, j in source:
        a, b = int(i*sx), int(j*sy)
        right = int((i+1)*sx)
        bottom = int((j+1)*sy)
        pixels.update((x+u, y+v) for u in range(a, right) for v in range(b, bottom))
    return pixels


def render(tmp, name, caption):
    w, h, lw, lh, sx, sy, light = panels[name]
    glyphs, advance = text_pixels(name, caption)
    gx = name.startswith('Gx')
    offset = int(name.startswith('ST7789-'))
    width = (math.ceil if gx else int)(advance/sx)
    role = caption in ('Room Server', 'Repeater')
    version_pixels, advance = text_pixels(name, VERSION if role else caption)
    version_width = (math.ceil if gx else int)(advance/sx)
    physical_height = 128 if name == 'Gx-213_B74' else h
    line_height = 22 if gx else 20 if offset else {
        'ST7735': 10, 'ST7789LCD': 22, 'NV3001B': 18}.get(name, 0)
    calls = sp.check_output([tmp/'capture', str(lw), str(lh), str(width), caption,
                             str(version_width), VERSION+'-abcdef0' if role else '',
                             str(w), str(physical_height), str(sy), str(line_height)], text=True).splitlines()
    runs = [line for line in calls if line.startswith('run ')]
    calls = [line for line in calls if not line.startswith('run ')]
    if role:
        assert calls[-1].split(' ', 3)[3] == VERSION, (name, calls[-1])
    if name == 'U8g2':
        labels = [line.split(' ', 3)[3] for line in calls]
        data = sp.check_output([tmp/'tiny', *labels])
        pts = {(x,y) for x in range(w) for y in range(h) if data[y//8*w+x] & (1 << (y%8))}
        assert pts and len(labels) == 3+role
        # A small, symmetric double-cross shield beside two U8g2 lines.
        if role:
            assert labels == ['MeshCore', 'Hardened', caption, VERSION]
            assert all(any(y//10 == row for x,y in pts) for row in range(4))
            return pts, pts, 'Four text lines fit the compact panel.'
        version = VERSION
        data = sp.check_output([tmp/'tiny', *labels[:2], version])
        alt = {(x+11 if y < 20 else x, y+5 if y < 20 else y+9)
               for x in range(w) for y in range(h) if data[y//8*w+x] & (1 << (y%8))}
        for j,radius in enumerate([5,6,8,8,8,8,7,7,7,7,8,8,7,6,5,4,3,2,1,0]):
            for i in range(-radius,radius+1):
                if abs(i)<=1 and 3<=j<=14 or abs(i)<=4 and j in (6,7,10,11):
                    continue
                alt.add((13+i,3+j))
        assert all(0 <= i < w and 0 <= j < h for i,j in alt)
        return pts, alt, 'Text only. Compact client omits the Alpha suffix.' if caption.startswith('v') else 'Text only.'
    logo, text = [c.split(' ', 3) for c in calls[:2]]
    assert logo[0] == 'logo' and text[3] == caption
    raw = bytes.fromhex(logo[3])
    source = {(i%128,i//128) for i in range(128*44) if raw[i//8] & (128 >> (i%8))}
    x, y = int(int(logo[1])*sx), int(int(logo[2])*sy)+offset
    if line_height:
        mark = set()
        for line in runs:
            rx, ry, rw, rh = map(int, line.split()[1:])
            mark.update((i, j+offset) for i in range(rx,rx+rw) for j in range(ry,ry+rh))
        # Independently check every emitted run against square source pixels.
        scale = 2 if w >= 256 else 1
        left = (w-128*scale)//2
        top = bounds(mark)[1][0] - bounds(source)[1][0]*scale
        assert mark == raster(source, left, top, scale, scale), name
    else:
        mark = raster(source, x, y, 1, 1)
    assert all(0 <= i < w and 0 <= j < h for i,j in mark), name
    tx, ty = int(int(text[1])*sx), int((int(text[2])+10*gx)*sy)+offset
    letters = {(tx+i,ty+j) for i,j in glyphs}
    if role:
        _, vx, vy, _ = calls[2].split(' ', 3)
        vx, vy = int(int(vx)*sx), int((int(vy)+10*gx)*sy)+offset
        version_ink = {(vx+i,vy+j) for i,j in version_pixels}
        assert bounds(mark)[1][1] < bounds(letters)[1][0], name
        assert bounds(letters)[1][1] < bounds(version_ink)[1][0], name
        assert all(0 <= i < w and 0 <= j < h for i,j in letters | version_ink), name
        letters |= version_ink
        # Treat both captions as one centered block for the design study.
        glyphs = letters
    issues = []
    for label, pts in [('Logo', mark), ('Caption', letters)]:
        (left,right),(top,bottom) = bounds(pts)
        if left < 0 or right >= w or top < 0 or bottom >= h:
            issues.append(label+' outside visible area.')
        if abs(left+right+1-w) > 6:
            issues.append(label+' off center.')
    assert bounds(mark)[1][1] < bounds(letters)[1][0], name
    assert all(0 <= i < w and 0 <= j < h for i,j in letters), name
    if name == 'E290':
        issues.append('Compare the larger 2× logo.')
    if name == 'E213' and not role:
        issues.append('Compare the larger version text.')
    if mark & letters:
        issues.append('Overlapping pixels.')
    current = mark | letters
    if not issues:
        return current, current, f'{scale if line_height else 1}× integer logo scale. No clipping detected.'
    # Design study only. Use equal scales and center visible ink as a single unit.
    (a,b),(c,d) = bounds(glyphs)
    gap = max(4, h//14)
    scale = 2 if w >= 256 else 1
    if not role:
        glyphs = raster(glyphs, 0, 0, 2, 2)
        (a,b),(c,d) = bounds(glyphs)
    proposed = raster(source, 0, 0, scale, scale)
    (l,r),(t,u) = bounds(proposed)
    top = (h-(u-t+1)-gap-(d-c+1))//2
    alt = {(i+(w-l-r-1)//2, j+top-t) for i,j in proposed}
    alt.update((i+(w-a-b-1)//2, j+top+u-t+1+gap-c) for i,j in glyphs)
    assert all(0 <= i < w and 0 <= j < h for i,j in alt)
    return current, alt, ' '.join(issues)


def inventory():
    config = dict(json.loads(sp.check_output(['pio','project','config','--json-output'])))
    targets = sp.check_output(['bash','build.sh','build-firmware-assets','--profile','suite','--list'], text=True)
    groups = {}
    for target in targets.splitlines():
        env = dict(config['env:'+target])
        flags = ' '.join(env['build_flags'])
        defs = dict(re.findall(r'-D\s*(\w+)=([^\s]+)', flags))
        driver = defs.get('DISPLAY_CLASS', 'None')
        name = driver.removesuffix('Display')
        if name == 'GxEPD':
            name = 'Gx-'+defs.get('EINK_DISPLAY_MODEL','GxEPD2_150_BN').removeprefix('GxEPD2_')
        if name == 'ST7789':
            name += '-T190' if 'HELTEC_VISION_MASTER_T190' in flags else '-M9' if 'DISPLAY_SCALE_X' in defs else '-T114'
        role = target.lower()
        caption = ('Repeater' if 'repeater' in role else 'Room Server' if 'room_server' in role
                   else VERSION.split('-')[0] if 'ui-tiny' in str(env['build_src_filter']) else VERSION)
        if name in ('None','NullDisplayDriver'):
            caption = ''
        else:
            panel = panels[name]
            for i, axis in enumerate('XY'):
                for prefix in ['EINK_SCALE_', 'DISPLAY_SCALE_']:
                    if prefix+axis in defs:
                        assert float(defs[prefix+axis].rstrip('f')) == panel[4+i], target
        groups.setdefault((name,caption), []).append(target)
    return groups


def sheet(rows, path):
    # Three role columns, one driver per row, at panel resolution.
    names = list(dict.fromkeys(n for n, _, _ in rows))
    pixels = set()
    for name, col, pts in rows:
        w,h,*_,white = panels[name]
        x, y = col*332+(332-w)//2, names.index(name)*252+(252-h)//2
        if white:
            pts = {(i,j) for i in range(w) for j in range(h)} - pts
        else:
            pts = pts | {(i,j) for i in range(-1,w+1) for j in (-1,h)} | {
                (i,j) for i in (-1,w) for j in range(h)}
        pixels.update((x+i,y+j) for i,j in pts)
    path.write_bytes(png(996,252*len(names),pixels,False))


def main():
    OUT.mkdir(exist_ok=True, parents=True)
    groups = inventory()
    cards, records, current, proposals = [], [], [], []
    count = 0
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        compile_capture(tmp)
        for (name,caption), targets in sorted(groups.items(), key=lambda p: (
                not p[0][1], p[0][0], not p[0][1].startswith('v'), p[0][1])):
            labels = '<br>'.join(map(html.escape,targets))
            if not caption:
                records.append(dict(driver=name, targets=targets, status='No enabled splash'))
                cards.append(f'<article><h2>{name} · No enabled splash</h2><details><summary>{len(targets)} targets</summary>{labels}</details></article>')
                continue
            count += len(targets)
            role = 'Client' if caption.startswith('v') else caption
            col = ('Client','Repeater','Room Server').index(role)
            w,h,*_,white = panels[name]
            pts,alt,note = render(tmp, name, caption)
            current.append((name,col,pts))
            if pts != alt:
                proposals.append((name,col,alt))
            files = {}
            views = ''
            for label,frame in [('Current',pts),('Proposal',alt)]:
                if label == 'Proposal' and pts == alt:
                    continue
                file = f'{name}-{role.replace(" ","-")}-{label}.png'
                data = png(w,h,frame,white)
                (OUT/file).write_bytes(data)
                files[label] = file
                encoded = base64.b64encode(data).decode()
                views += f'<figure><figcaption>{label}</figcaption><img width="{w}" height="{h}" alt="{name} {role} {label}" src="data:image/png;base64,{encoded}"></figure>'
            records.append(dict(driver=name, size=[w,h], role=role, caption=caption, version=caption if role == 'Client' else VERSION,
                                targets=targets, files=files, observation=note))
            examples = ', '.join(dict.fromkeys(re.split('_(?:companion|room_server|repeater)',t,flags=re.I)[0] for t in targets))
            cards.append(f'''<article data-review="{int(pts != alt or name=='U8g2')}">
            <h2>{name} · {w} × {h} · {role}</h2><p>{html.escape(examples)}</p>
            <div class="frames">{views}</div><p class="note">{note}</p>
            <details><summary>{len(targets)} build targets</summary>{labels}</details></article>''')
    assert len(current) == len([g for g in groups if g[1]])
    for index in range(0,len(panels),4):
        names = sorted(panels)[index:index+4]
        sheet([r for r in current if r[0] in names],OUT/f'review-{index//4}.png')
    sheet(proposals,OUT/'alternatives.png')
    cards.sort(key=lambda c: (not ('WioTrackerL1_' in c), 'data-review="1"' not in c, 'data-review' not in c))
    (OUT/'manifest.json').write_text(json.dumps(records,indent=2)+'\n')
    total = sum(len(v) for v in groups.values())
    title = f'{count} screen builds · {len(current)} layouts · {total-count} without active display'
    template = Path('scripts/hil/splash_gallery.html').read_text()
    (OUT/'index.html').write_text(template.replace('@title',title).replace('@version',VERSION).replace('@cards',''.join(cards)))
    print(title)


if __name__ == '__main__':
    main()
