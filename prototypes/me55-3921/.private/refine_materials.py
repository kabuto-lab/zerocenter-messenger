from pathlib import Path
import re

root=Path(__file__).resolve().parent.parent
app=(root/'app.js').read_text(encoding='utf-8')
start=app.index('const paths = {')
end=app.index('const state =',start)
app=app[:start]+'''// Official VK SVGs are bundled locally; viewBoxes and outline geometry stay intact.
const icon = (name, extra='') => (ME55_ICONS[name] || ME55_ICONS.info).replace('class="vk-icon"', `class="vk-icon ${extra}"`);
'''+app[end:]
app=app.replace("${id==='profile'?'<b class=\"mini-avatar\">А</b>':icon(id)}",'${icon(id)}')
app=app.replace('${avatar(item)}<time class="compact-time"','<span class="row-avatar">${avatar(item)}${item.unread&&state.section!==\'contacts\'?`<b class="unread" aria-hidden="true">${item.unread}</b>`:\'\'}</span><time class="compact-time"')
app=app.replace('${item.pinned?`<svg class="pin-mini" viewBox="0 0 24 24" aria-hidden="true">${paths.pin}</svg>`:\'\'}',"${item.pinned?icon('pin','pin-mini'):''}")
app=app.replace('${item.unread&&state.section!==\'contacts\'?`<b class="unread">${item.unread}</b>`:\'\'}','')
app=app.replace("orbit:'#14171b'","orbit:'#071b17'")
app=app.replace('Светлая, спокойная поверхность и кобальтовый акцент.','Светлый фарфор, кобальтовый акцент и выпуклые кнопки с мягкими тенями.')
app=app.replace('Тёмный графит с физической глубиной. Кнопки приподняты, поля утоплены, выбранный переключатель мягко вжимается в поверхность. Короткое движение и направленные микротени делают нажатие ощутимым.','Очень тёмная сине-зелёная поверхность, как августовская листва вечером. Большое рассеянное пятно света мягко освещает фон. Кнопки, значки и аватары вдавлены в материал; нажатие немного углубляет их. В обеих темах — JetBrains Mono и иконки VK.')
(root/'app.js').write_text(app,encoding='utf-8')

css=(root/'styles.css').read_text(encoding='utf-8')
css=css.replace('font-family:"Segoe UI",Roboto,Arial,sans-serif;','font-family:"JetBrains Mono",ui-monospace,Consolas,monospace;')
css='''@font-face{font-family:"JetBrains Mono";src:url("assets/fonts/JetBrainsMono-Variable.woff2") format("woff2");font-style:normal;font-weight:100 800;font-display:swap}
'''+css
css=css.replace('font-family:ui-monospace,Consolas,monospace;','font-family:inherit;')
# Remove the superseded graphite/raised Orbit material, including phone overrides.
start=css.index('body[data-world=orbit]{')
end=css.index('@container (max-width:650px){',start)
css=css[:start]+css[end:]
css=re.sub(r'^ body\[data-world=orbit\].*\n','',css,flags=re.M)
css=css.replace('.row-identity{display:contents}', '.row-identity{display:contents}.row-avatar{display:block;position:relative;flex:none}.vk-icon{stroke:none;fill:currentColor}')
css=css.replace('.unread{height:18px;', '.unread{position:absolute;left:-9px;top:8px;z-index:2;height:18px;')
css=css.replace('.compact-chats .row-identity>.avatar','.compact-chats .row-avatar>.avatar')
css=css.replace('.compact-chats .unread{position:absolute;left:-31px;top:8px;box-shadow:0 0 0 2px var(--side);height:17px;min-width:17px;border-radius:6px;font-size:11px}', '.compact-chats .unread{left:-9px;top:7px;box-shadow:0 0 0 2px var(--side);height:18px;min-width:18px;border-radius:6px;font-size:10px}')
css=css.replace('.compact-search .compact-control{box-shadow:none!important;background:transparent!important}', '.compact-search .compact-control{margin-left:3px}')
# Allow four monospace navigation labels to fit even at a 320px viewport.
css=css.replace('min-width:64px;width:auto;padding:5px 14px;', 'min-width:0;flex:1;width:auto;padding:5px 7px;')
css=css.replace('.nav-item svg{height:21px;width:21px}', '.nav-item svg{height:24px;width:24px}')
css=css.replace('.header-person strong{font-size:14px;max-width:165px}', '.header-person strong{font-size:13px;max-width:165px}')
(root/'styles.css').write_text(css,encoding='utf-8')

html=(root/'index.html').read_text(encoding='utf-8')
html=html.replace('<link rel="stylesheet" href="styles.css">','<link rel="preload" href="assets/fonts/JetBrainsMono-Variable.woff2" as="font" type="font/woff2" crossorigin>\n  <link rel="stylesheet" href="styles.css">\n  <link rel="stylesheet" href="materials.css">')
html=html.replace('<script src="app.js" defer>', '<script src="assets/vk-icons.js" defer></script>\n  <script src="app.js" defer>')
(root/'index.html').write_text(html,encoding='utf-8')
print('Updated local font, VK renderer, avatar badges and removed old Orbit materials.')
