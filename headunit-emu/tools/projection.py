"""Compare selected Linux files using 7-Zip stdout only. No firmware code runs."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SEVEN = shutil.which('7z') or str(Path(os.environ.get('ProgramFiles', 'C:/Program Files'))
                                  / '7-Zip' / '7z.exe')
FILES = {
    'lib/systemd/system/cplay-dhcpd.service': ['WLAN_INTERFACE=wlan0', 'cplay-dhcpd.conf'],
    'lib/systemd/system/unifi_sdio_load.service': ['unifi_sdio_load.sh'],
    'usr/bin/unifi_sdio_load.sh': ['modprobe unifi_sdio'],
    'usr/etc/prcm/component_launcher_static_startup_accon.xml': [
        '<name>carplay_ps</name>', '<name>androidauto</name>', '<name>telwifi</name>',
        'cplay-hostapd', 'cplay-dhcpd'],
    'usr/lib64/libaauto-wl-touch.so': ['wl_touch_interface', 'libwayland-client.so.0'],
    'lib/systemd/system/cplay-hostapd.service': ['cplay-hostapd.conf'],
    'lib/systemd/system/wifi-setup.service': ['mlan0', 'wlan0'],
    'lib/systemd/system/carplay.service': ['/bin/carplayd'],
    'lib/systemd/system/androidauto.service': ['/usr/bin/androidauto_ps'],
    'etc/hostapd/cplay-hostapd.conf': ['interface=wlan0', 'driver=nl80211', 'hw_mode=g', 'channel=6'],
    'etc/kmodule_loader_cfg/wifi-setup.conf': ['mwifiex_pcie'],
    'etc/pfcfg/carplay.cfg': ['#extended-features-1', 'CarPlay over wireless'],
    'opt/platform/carplay-wifi-smoketest.sh': ['Wireless router adapter', 'bluetooth dongle'],
    'lib64/libipod-iap2-session.so': ['iAP2FillMsgBufiAP2WirelessCarPlayTransportComponent',
                                     'iAP2ParseiAP2WirelessCarPlayUpdateParameter'],
    'lib64/libcarplay-plugin.so': ['iAP2WiFiCommThread'],
    'usr/bin/carplay_ps': ['VIEW_MODE_WIFI_HOTSPOT_SETTING'],
    'usr/sbin/hostapd': [],
    'usr/lib64/libWifiHotspotServicesvcontainer.so': [],
    'lib/firmware/mrvl/pcieuart8897_combo.bin': [],
    'lib/modules/denso/unifi_sdio.ko': ['CSR UniFi (SDIO)', 'parm=use_5g:Use the 5G (802.11a) radio band'],
    'usr/bin/csr_wifi_application': ['CsrWifiTeWfaStartAp', 'nme_core_validate_ap_start_req'],
    'lib/systemd/system/tel.service': ['unifi_sdio_load.service', 'start_tel_service.sh'],
    'usr/bin/start_tel_service.sh': ['/usr/bin/proc_tel'],
    'usr/bin/proc_tel': ['libwhs.so', 'libwcm.so', 'libwccm.so'],
    'usr/lib64/libwcm.so': ['CSR_WIFI_NME_AP_START_REQ', 'nme_core_validate_ap_start_req', '/dev/unifi0'],
    'usr/lib64/libwccm.so': ['/dev/unifi0'],
    'usr/lib64/libwhs.so': ['WifiHotspotServiceAgent', 'DcmBridgeManagerService'],
    'usr/bin/androidauto_ps': ['libaauto-aoap-transport.so', 'AoapTransport', 'libaauto-receiver.so'],
    'usr/etc/tel/androidauto/androidauto_ps.config': [],
    'usr/lib64/libAndroidAutoServicesvcontainer.so': [],
}
WIRELESS = re.compile(rb'wireless|wi-?fi|hostapd|tcptransport|tcpconnection|access.?point|tcpip', re.I)


def driver_info(data):
    """Read ELF64 little-endian section and symbol tables of the shipped .ko."""
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', data, 16) != (1, 62):
        raise ValueError('Expected x86-64 relocatable kernel module')
    offset, = struct.unpack_from('<Q', data, 40)
    step, count = struct.unpack_from('<HH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset+i*step) for i in range(count)]
    found = {}
    for table in sections:
        if table[1] != 2:  # SHT_SYMTAB
            continue
        names = sections[table[6]]
        strings = data[names[4]:names[4]+names[5]]
        for pos in range(table[4], table[4]+table[5], table[9]):
            name, info, _, index, value, size = struct.unpack_from('<IBBHQQ', data, pos)
            symbol = strings[name:strings.index(b'\0', name)]
            if not 0 < index < count:
                continue
            section = sections[index]
            if symbol in (b'sme_ap_start', b'sme_ap_stop', b'sme_ap_config'):
                if info & 15 == 2 and section[2] & 4 and size:
                    found[symbol.decode()] = dict(code_bytes=size)
            if symbol == b'use_5g' and size == 4 and info & 15 == 1:
                initial = 0 if section[1] == 8 else struct.unpack_from('<i', data, section[4]+value)[0]
                found['use_5g'] = dict(initial_value=initial)
    return found


def scan(img):
    # 7-Zip 23.01 -ba emits 53 characters of metadata before the pathname.
    listing = subprocess.check_output([SEVEN, 'l', '-ba', '-sccUTF-8', str(img)])
    paths = {row[53:].replace('\\', '/') for row in listing.decode('utf-8').splitlines()}
    if 'usr/bin/androidauto_ps' not in paths:
        raise ValueError('Unexpected 7-Zip listing or firmware layout')
    selected = set(FILES) | {p for p in paths if p.startswith('usr/lib64/libaauto')}
    report = {}
    for p in sorted(selected):
        if p not in paths:
            report[p] = None
            continue
        data = subprocess.check_output([SEVEN, 'x', '-so', str(img), p.replace('/', os.sep)])
        if not data:
            raise ValueError(f'Empty 7-Zip result for {p}')
        item = report[p] = dict(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
        if data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'\x3e\x00':
            item['elf'] = 'x86-64'
        if FILES.get(p):
            item['markers'] = [s for s in FILES[p] if s.encode() in data]
        if p.endswith('unifi_sdio.ko'):
            item['driver'] = driver_info(data)
        if 'androidauto' in p.lower() or 'libaauto' in p:
            item['wireless_terms'] = sorted({x.lower().decode() for x in WIRELESS.findall(data)})
    return report


if __name__ == '__main__':
    result = {}
    inventory = json.loads((ROOT/'analysis/inventory.json').read_text(encoding='utf-8'))
    for archive, info in inventory.items():
        for model, package in info.get('packages', {}).items():
            version = package['entries'][0]['version']
            img = ROOT/'tmp'/'linux'/Path(archive).stem/model/'Linux_rfs.img'
            expected = next(e for e in package['entries'] if e['name'] == img.name)
            with img.open('rb') as f:
                if hashlib.file_digest(f, 'sha256').hexdigest() != expected['sha256']:
                    raise ValueError(f'Image digest mismatch for {version}')
            print(version, flush=True)
            result[version] = scan(img)
    (ROOT/'analysis/projection.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
