# ME55 / 3921 working direction

Mode: Operate. Artifact: ../index.html. Code-led interactive prototype, no generated raster assets or approved comp. Development notes stay out of the preview server whitelist.

## Direction contract
THESIS: A compact daily messenger imagined in 3921 whose familiar actions feel physical. The user narrowed three alternatives to one interface with two themes and explicitly removed Vector.

OWN-WORLD: Lumen retains raised porcelain and cobalt actions. Orbit's latest direction replaces carved bevels with nearly black cool-green forest glass: diffuse ambient light, small reflections, soft shadows and minimal elevation. Header and tabs are subtly translucent. 48px circular avatars have a fine inner edge; small desaturated unread counters still overlap their left edge. Local JetBrains Mono and official VK icons remain. Layout, hierarchy and Russian text are pinned; a new layout or changed copy is out of scope.

STORY: Find a person, read up to three lines directly in the list, open a conversation and understand exactly what happened to each outgoing message. Add a demo contact by ID/QR, create a group, view profile, recover a failed attempt without a false delivery claim.

FIRST VIEWPORT: Desktop uses vertical navigation, list and conversation. Phone opens on one compact toolbar: Chats, All, unread icon, plus, expanding search. In Orbit a 11.5px semibold name sits above a circular 48px avatar, a 10.5px timestamp below; the right side keeps three 15px preview lines at 1.52 leading. 104px minimum rows preserve compactness. Search sweeps left; other controls withdraw. The status line remains above the 74px translucent bottom bar. Icon, compact, navigation and row press feedback is 160ms; primary/send retain the shared 140ms. Controls compress 1px/1.5%; reduced motion suppresses animation. Lumen geometry remains unchanged.

FORM: User-pinned refinement supersedes the initial concept roll. Initial exploration seed:257bbdb881170e87; final direction selected by user feedback on 2026-10-26. Lumen and Orbit are themes, not competing navigation concepts. Vector removed from shipped HTML, CSS and JavaScript.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Scope and evidence

2026-10-27: Chats rows alternate light/dark green in both themes, beginning with light. `nth-of-type` counts only conversation buttons, so section headings never shift parity; filtered lists restart correctly. Selection and pointer feedback retain the base color.
Only prototypes/me55-3921 may change. Other agents work in src/, dist/, tests and shared configs. No changes to real messaging, cryptography, wire, Tauri or Android native code. Synthetic data only. No delivered/read labels. Background Android, relay recovery and QR scanning are simulated. Browser verification is not physical Android verification.

Preview canon: user explicitly forbids opening, switching or refreshing the built-in browser, including for verification. Do not automatically launch another browser. Provide links only. Old captures under .impeccable/review show a prior revision, not the current materials. This revision is checked by asset validation, CSS parsing, contrast calculation, HTTP checks and a DOM simulation without a browser or rendering engine. Device rendering remains for user inspection.
