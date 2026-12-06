# ME55 / 3921 browser prototype

One messenger interface with two themes: raised porcelain Lumen and refined, nearly black cool-green Orbit. Orbit uses diffuse light, minimal elevation, circular avatars and softly translucent bars. Both use local JetBrains Mono and official VK icons. Vector is removed.

From this folder, run:

```powershell
.\start-preview.ps1
```

Then open http://127.0.0.1:43921 yourself. The launcher starts only the HTTP server and never opens a browser. Agents must follow AGENTS.md: give a link, never open or manipulate a browser. The launcher uses the bundled Node runtime when available, otherwise `node` from PATH. No build or package install is required.

Try the Android preview, expand search in the Chats toolbar, open a conversation, send text, switch network scenarios, retry, create a group, and add a contact using the demo ID or QR action. `?theme=orbit&device=phone` opens the dark phone preview.

Everything is synthetic and kept in page memory. Reload resets edits. No Tauri, real messaging, camera, profile access or recipient delivery/read receipts are used. Android background behavior is simulated, not device-tested.

`DESIGN.md` and `.impeccable/design.json` record this prototype's built visuals only. `PRODUCT.md` records scope and constraints. The local server serves only the shipped HTML, CSS, JavaScript, font, QR assets and asset licenses; design notes and review evidence are outside its whitelist. Asset origins and pinned commits are in `assets/SOURCES.json`; licenses are in `assets/licenses/`.
