"""Vendor official, commit-pinned UI assets. No network requests at UI runtime."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib
import json
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    'vk': ('VKCOM/icons', '750d7af55c69a1299923d6422b0f04c21fe60aaa'),
    'font': ('JetBrains/JetBrainsMono', '19371302b95d218af43299bce79ddbddd0bc364d'),
}
ICONS = {
    'chats': 'message_outline', 'groups': 'users_3_outline',
    'contacts': 'users_outline', 'profile': 'user_circle_outline',
    'plus': 'add_outline', 'search': 'search_outline',
    'arrow': 'chevron_right_outline', 'back': 'arrow_left_outline',
    'send': 'send', 'close': 'cancel_outline', 'info': 'info_circle_outline',
    'lock': 'lock_outline', 'check': 'done_outline', 'clock': 'clock_outline',
    'retry': 'refresh_outline', 'alert': 'error_outline',
    'signal': 'globe_outline', 'offline': 'globe_cross_outline',
    'qr': 'qr_code_outline', 'copy': 'copy_outline', 'desktop': 'computer_outline',
    'phone': 'smartphone_outline', 'pin': 'pin_outline', 'moon': 'moon_outline',
    'motion': 'play_speed_outline', 'unread': 'message_unread_top_outline', 'edit': 'edit_outline',
}

def fetch(source, path):
    repo, commit = SOURCES[source]
    url = f'https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(path)}'
    request = urllib.request.Request(url, headers={'User-Agent': 'ME55-local-prototype'})
    return urllib.request.urlopen(request, timeout=40).read()

def icon_asset(entry):
    key, name = entry
    path = f'packages/icons/src/svg/28/{name}_28.svg'
    data = fetch('vk', path)
    dest = ROOT / 'assets/vk' / f'{name}_28.svg'
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    svg = ET.fromstring(data)
    # Remove editor metadata and repeated IDs; selected icons contain no references/defs.
    for parent in list(svg.iter()):
        for child in list(parent):
            if child.tag.split('}')[-1] in ('title', 'desc') or (child.tag.split('}')[-1] == 'defs' and not len(child)):
                parent.remove(child)
    for node in svg.iter():
        assert node.tag.split('}')[-1] in ('svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'polygon', 'polyline', 'line')
        assert not any(k.startswith('on') or 'href' in k or 'url(' in v for k,v in node.attrib.items())
        node.attrib.pop('id', None)
        node.attrib.pop('version', None)
    svg.set('class', 'vk-icon')
    svg.set('aria-hidden', 'true')
    svg.set('focusable', 'false')
    ET.register_namespace('', 'http://www.w3.org/2000/svg')
    markup = ET.tostring(svg, encoding='unicode')
    return key, markup, {'source':path, 'file':dest.relative_to(ROOT).as_posix(), 'sha256':hashlib.sha256(data).hexdigest()}

with ThreadPoolExecutor(max_workers=8) as pool:
    entries = list(pool.map(icon_asset, ICONS.items()))
bundle = {key:markup for key,markup,_ in entries}
(ROOT/'assets/vk-icons.js').write_text(
    '// VKCOM/icons · MIT · see assets/licenses/VK-Icons-LICENSE.txt\n'
    '// Generated from commit-pinned originals by .private/vendor_assets.py.\n'
    'const ME55_ICONS = Object.freeze(' + json.dumps(bundle,ensure_ascii=False,indent=2) + ');\n',encoding='utf-8')

font = fetch('font', 'fonts/webfonts/JetBrainsMono[wght].woff2')
assert font[:4] == b'wOF2'
(ROOT/'assets/fonts').mkdir(exist_ok=True)
(ROOT/'assets/fonts/JetBrainsMono-Variable.woff2').write_bytes(font)
(ROOT/'assets/licenses').mkdir(exist_ok=True)
(ROOT/'assets/licenses/JetBrainsMono-OFL.txt').write_bytes(fetch('font','OFL.txt'))
(ROOT/'assets/licenses/VK-Icons-LICENSE.txt').write_bytes(fetch('vk','LICENSE'))
manifest = {
    'sources':{key:{'repository':f'https://github.com/{repo}', 'commit':commit} for key,(repo,commit) in SOURCES.items()},
    'icons':{key:meta for key,_,meta in entries},
    'font':{'file':'assets/fonts/JetBrainsMono-Variable.woff2', 'source':'fonts/webfonts/JetBrainsMono[wght].woff2', 'sha256':hashlib.sha256(font).hexdigest()},
}
(ROOT/'assets/SOURCES.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(f'Vendored {len(bundle)} official VK icons; variable font: {len(font):,} bytes.')
