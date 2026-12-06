from pathlib import Path
from datetime import datetime, timezone
import json, re

root=Path(__file__).resolve().parent.parent
material=(root/'materials.css').read_text(encoding='utf-8')
orbit=material.split('body[data-world=orbit] {',1)[1].split('\n}',1)[0]
tokens=dict(re.findall(r'--([\w-]+):\s*(#[\da-f]+);',orbit))
font='JetBrains Mono, ui-monospace, Consolas, monospace'
doc=(root/'DESIGN.md').read_text(encoding='utf-8')
front=doc.split('---',2)[1]
front=front.replace('light porcelain and dark graphite','raised light porcelain and recessed dark blue-green foliage')
front=front.replace('Segoe UI, Roboto, Arial, sans-serif',font).replace('"ui-monospace, Consolas, monospace"',f'"{font}"')
for name,value in tokens.items():
    front=re.sub(rf'(  orbit-{name}: )"[^"]+"',rf'\g<1>"{value}"',front)
front=front.replace('  filter-active:\n    backgroundColor: "{colors.lumen-selected}"\n    textColor: "{colors.lumen-accent}"','  filter-active:\n    backgroundColor: "{colors.lumen-accent}"\n    textColor: "{colors.lumen-accent-text}"')

narrative='''# Design System: ME55 3921 prototype

This record applies only to this standalone prototype. The implementation lives in `styles.css`, `materials.css`, `app.js`, `index.html` and locally bundled assets. The latest explicit user feedback supersedes the previous graphite Orbit study.

## Two materials, one layout

Lumen is raised light porcelain: upper-left edge light, a soft lower-right cast shadow, cobalt actions and lifted avatars. Pressing a control briefly compresses its depth.

Orbit is extremely dark blue-green August foliage. A restrained circular radial gradient falls across the shared app background; translucent navigation and inbox surfaces preserve the continuity of that light. The phone uses a 380px light radius and desktop uses 640px. Buttons, navigation, icons in settings, avatars, message bubbles, search and composer are recessed. The dark upper-left inner shadow and a fine lower-right inner highlight make the depression legible. Pressing deepens it. Primary controls are moss green with light text; outgoing messages remain dark green. No graphite surfaces or pale blue buttons remain in this theme.

## Typography and icons

Both themes use a local variable JetBrains Mono WOFF2, weights 100–800. The complete Cyrillic alphabet, including Ё/ё, is present. There is no external font request and no dependency on an installed JetBrains font. The monospace system fallback remains while `font-display:swap` loads. Ligatures are disabled for everyday conversation. Rendering can still differ between browsers and operating systems; cross-device pixel identity is not claimed.

The 27 interface glyphs come from the official VKCOM/icons repository, with original 28px viewBoxes. Their shapes are bundled as inline SVG with `currentColor`, no stroke override and no React dependency. Profile navigation uses the VK profile icon. Source commits, file hashes and licenses are in `assets/SOURCES.json` and `assets/licenses/`.

## Compact conversation list

On phone, a single row contains Чаты, Все, unread, add and search. Search expands left to replace the row; hidden controls become inert, focus moves into the field, and closing restores focus. Each chat has an 11px name over a 42px avatar and an 11px time underneath. A 15px preview occupies up to three lines on the right. Long names truncate inside a 60px identity column. The unread counter is inside a positioned avatar wrapper with `left:-9px`; it overlaps the left edge and cannot consume preview text space. Navigation labels use 10px to accommodate the monospace font on narrow phones.

Desktop keeps the list beside the conversation, with the same avatar-attached unread counter. Theme switching preserves content and state. Vector remains removed.

## Interaction and accessibility

Icon controls retain 44px touch targets, primary actions 48px. Focus uses visible outlines or a container ring. Search reveal is 250ms; material press response is 140ms, moving 1px and scaling to .97 in Lumen / .98 in Orbit. Conversation entry is 240ms and message entry is 220ms. OS reduced-motion preference and the profile motion setting disable animations and transitions. Background lighting is static CSS; there is no continuous animation or full-surface blur.

All messages, contacts, QR IDs and transport states are synthetic. The statuses remain saved, queued, transferring, handed to network, or failed; none claims recipient delivery or reading. No real transport, camera, persistence, crypto or native Android code is changed.

## Preview and verification canon

Never open, refresh or switch a browser automatically for this work. Provide links for the user to inspect. `AGENTS.md` records this explicit preference. This material revision is checked by JavaScript syntax, CSS parsing, font coverage, asset integrity/HTTP loading, calculated text contrast and DOM interaction simulation without a browser. Existing screenshots and the earlier review verdict predate this revision and do not verify its rendered appearance. Actual browser and device appearance remains for user inspection.
'''
(root/'DESIGN.md').write_text('---'+front+'---\n\n'+narrative,encoding='utf-8')

sidecar=json.loads((root/'.impeccable/design.json').read_text(encoding='utf-8'))
sidecar['generatedAt']=datetime.now(timezone.utc).isoformat()
for name,meta in sidecar['extensions']['colorMeta'].items():
    if name.startswith('orbit-'):
        meta.pop('tonalRamp',None)  # Old graphite ramps were inspection aids, not shipped tokens.
raised='inset 1px 1px 1px #ffffffed, inset -1px -1px 1px #a7b6d324, 3px 4px 8px #6c7b9b28, -3px -3px 7px #ffffffb3'
recessed='inset 3px 4px 8px #020f0bc2, inset -1px -1px 2px #a0d6b72b'
pressed='inset 4px 6px 10px #010d0acc, inset -1px -1px 2px #a0d6b72b'
sidecar['extensions']['shadows']=[
    {'name':'lumen-raised','value':raised,'purpose':'Porcelain controls and navigation rise above their surface.'},
    {'name':'orbit-recessed','value':recessed,'purpose':'All Orbit controls sit inside the surface.'},
    {'name':'orbit-pressed','value':pressed,'purpose':'Press deepens the existing recess.'},
]
for entry in sidecar['extensions']['motion']:
    if entry['name']=='orbit-press':entry.update(name='material-press',value='140ms',purpose='1px movement; Lumen compresses, Orbit deepens.')

bundle=(root/'assets/vk-icons.js').read_text(encoding='utf-8')
icons=json.loads(bundle.split('Object.freeze(',1)[1].rsplit(');',1)[0])
for comp in sidecar['components']:
    comp['css']=comp['css'].replace('"Segoe UI",Roboto,Arial,sans-serif','"JetBrains Mono",ui-monospace,Consolas,monospace')
    if comp['name']=='Primary Action':
        comp['description']='Raised cobalt Lumen action; Orbit is recessed moss green.'
        comp['css']+='.ds-primary{background:linear-gradient(145deg,#5067f0,#3049d9);box-shadow:inset 1px 1px 1px #e1e7ff66,3px 5px 9px #334da333}'
    elif comp['name']=='Secondary Action':
        comp['css']+=f'.ds-secondary{{background:linear-gradient(145deg,#fff,#edf0f8);box-shadow:{raised}}}'
    elif comp['name']=='Orbit Raised Control':
        comp['name']='Orbit Recessed Control'
        comp['description']='Official VK icon inside a dark blue-green recess. Activation deepens the inner shadow.'
        comp['html']=f'<button class="ds-orbit-button" aria-label="Добавить контакт">{icons["plus"]}</button>'
        comp['css']=f'.ds-orbit-button{{width:44px;height:44px;display:inline-grid;place-items:center;border:0;border-radius:12px;background:linear-gradient(145deg,#0b261f,#173a2e);box-shadow:{recessed};color:#b2cbba;cursor:pointer;transition:box-shadow .14s,transform .14s}}.ds-orbit-button:active{{box-shadow:{pressed};transform:translateY(1px) scale(.98)}}.ds-orbit-button:focus-visible{{outline:3px solid #c1d6a4;outline-offset:4px}}.ds-orbit-button svg{{width:22px;height:22px;fill:currentColor;stroke:none}}@media(prefers-reduced-motion:reduce){{.ds-orbit-button{{transition:none!important}}}}'
    elif comp['name']=='Compact Active Filter':
        comp['description']='Raised cobalt selection in Lumen; recessed moss selection in Orbit.'
        comp['css']+=f'.ds-filter{{background:linear-gradient(145deg,#5067f0,#3049d9);color:#fff;box-shadow:{raised}}}'
    elif comp['name']=='Desktop Active Navigation':
        comp['html']=re.sub(r'<svg.*?</svg>',icons['chats'],comp['html'],flags=re.S)
        comp['css']+='.ds-nav svg{fill:currentColor;stroke:none}.ds-nav{box-shadow:inset 1px 1px 0 #c1cdff59,3px 5px 9px #334da333}'
    elif comp['name']=='Compact Chat Row':
        comp['html']=comp['html'].replace('<span class="ds-avatar">М</span>','<span class="ds-avatar-wrap"><span class="ds-avatar">М</span><b class="ds-unread">2</b></span>')
        comp['css']+='.ds-avatar-wrap{position:relative}.ds-unread{position:absolute;left:-9px;top:7px;min-width:18px;height:18px;padding:0 5px;display:grid;place-items:center;border-radius:6px;background:#334de8;color:white;font:650 10px "JetBrains Mono",monospace;outline:2px solid #f2f4f9}'
    elif comp['name']=='Incoming Message':
        comp['css']+='.ds-bubble{box-shadow:inset 1px 1px 1px #fff,3px 5px 12px -3px #7482a122}'
    elif comp['name']=='Message Composer':
        comp['html']=re.sub(r'<svg.*?</svg>',icons['send'],comp['html'],flags=re.S)
        comp['css']+=f'.ds-composer{{box-shadow:{raised}}}.ds-send svg{{fill:currentColor;stroke:none}}'

sidecar['narrative']={
    'northStar':'One interface. Two lights.',
    'overview':'One shared messenger layout. Lumen is raised porcelain with cobalt actions; Orbit is recessed dark blue-green foliage with a restrained circular pool of background light. JetBrains Mono and official VK icons are bundled locally. Prototype only; synthetic content.',
    'keyCharacteristics':['Compact toolbar and three-line previews.','Local Cyrillic variable font and official VK geometry.','Unread counters overlap the avatar on its left.','Raised Lumen; recessed Orbit.'],
    'rules':[
        {'name':'Preview canon','body':'Never open or manipulate a browser automatically. Give the user links.','section':'overview'},
        {'name':'Physical material','body':'Lumen rises; Orbit is recessed even before pressing. Keep background illumination restrained.','section':'elevation'},
        {'name':'Shared structure','body':'Theme changes preserve actions, content and state.','section':'overview'},
    ],
    'dos':['Keep the compact chat layout.','Respect reduced motion and visible focus.','Keep third-party assets and licenses local.','Use honest synthetic transport labels.'],
    'donts':['Do not restore Vector.','Do not use raised graphite controls in Orbit.','Do not place unread counters to the right of avatars.','Do not reuse old screenshots as current visual evidence.'],
}
(root/'.impeccable/design.json').write_text(json.dumps(sidecar,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print('Updated design record and sidecar to current user canon.')
