"""Generate disposable USB-only builds of the full repeater and companion apps."""
from pathlib import Path
import re
import shutil

# Require a fresh tree so an old variant, local override or test patch cannot
# silently change the source set. Run from the repository root.
out = Path('.working/five-app-clean')
out.mkdir(parents=True, exist_ok=False)
for tree in ('src', 'examples', 'variants', 'arch', 'lib', 'boards'):
    shutil.copytree(tree, out/tree, ignore=shutil.ignore_patterns('__pycache__', '.git'))
(out/'scripts').mkdir()
shutil.copy('scripts/standard_firmware.py', out/'scripts')
for file in ('platformio.ini','build_as_lib.py','create-uf2.py','merge-bin.py'):
    shutil.copy(file,out/file)
shutil.copy('scripts/hil/FiveUsbRadio.h',out/'src')
for name in ('lilygo_techo_lite','thinknode_m5','wio-tracker-l1'):
    folder=out/'variants'/name
    h=folder/'target.h'
    h.write_text(h.read_text().replace('extern WRAPPER_CLASS radio_driver;', '#include <FiveUsbRadio.h>\nextern FiveUsbRadio radio_driver;'))
    cpp=folder/'target.cpp'
    text=cpp.read_text().replace('WRAPPER_CLASS radio_driver(radio, board);','FiveUsbRadio radio_driver(radio, board);\nFivePort fivePort;')
    text=re.sub(r'bool radio_init\(\) \{.*?\n\}', '''bool radio_init() {
#ifdef ESP32_PLATFORM
  fallback_clock.begin();
#endif
  rtc_clock.begin(Wire);
  return true;
}''',text,flags=re.S).replace('RadioNoiseListener rng(radio);','FixtureEntropy rng;')
    if 'radio.std_init' in text or 'FiveUsbRadio radio_driver' not in text or 'FixtureEntropy rng' not in text:
        raise ValueError(f'Radio isolation failed for {name}')
    cpp.write_text(text)
for file in ('companion_radio/main.cpp','companion_radio/MyMesh.cpp','simple_repeater/main.cpp'):
    path=out/'examples'/file
    text=re.sub(r'Serial\.(available|peek|read)\(',r'fivePort.\1(',path.read_text())
    text=text.replace('usb_serial_interface.begin(Serial);','usb_serial_interface.begin(fivePort);')
    text=text.replace('void loop() {','void loop() {\n  fivePort.poll(radio_driver,rtc_clock);')
    text=text.replace('  board.begin();','''  board.begin();
  const bool fresh = fiveStart();
  if (fresh) {
#ifdef NRF52_PLATFORM
    mesh::f1::finishMount();
    if (!InternalFS.format()) mesh::f1::storageHold();
#if defined(EXTRAFS) && !defined(QSPIFLASH) && defined(FIVE_COMPANION)
    if (!ExtraFS.format()) mesh::f1::storageHold();
#endif
#else
    SPIFFS.begin(true);
    if (!SPIFFS.format()) mesh::f1::storageHold();
    SPIFFS.end();
#endif
  }'''.replace('defined(FIVE_COMPANION)',str(int(file.startswith('companion')))))
    if file.endswith('main.cpp') and ('fiveStart()' not in text or 'fivePort.poll(' not in text):
        raise ValueError(f'USB transport missing from {file}')
    path.write_text(text)
