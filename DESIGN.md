---
name: ME55 — Lumen and Orbit
description: Shared Windows and Android Tauri messenger UI in raised light porcelain Lumen and
  Telegram-dark Orbit.
colors:
  lumen-canvas: '#e9ecf3'
  lumen-surface: '#fafbfe'
  lumen-side: '#f2f4f9'
  lumen-ink: '#192232'
  lumen-muted: '#596477'
  lumen-line: '#dfe3ed'
  lumen-accent: '#334de8'
  lumen-accent-text: '#fff'
  lumen-selected: '#e5eafa'
  lumen-incoming: '#fff'
  lumen-outgoing: '#334de8'
  lumen-outgoing-ink: '#fff'
  lumen-warn: '#8b500b'
  lumen-warn-bg: '#fff1d9'
  lumen-error: '#ac3342'
  lumen-error-bg: '#fce8eb'
  lumen-good: '#247263'
  lumen-control: '#fff'
  orbit-canvas: '#0e1621'
  orbit-surface: '#17212b'
  orbit-side: '#17212b'
  orbit-ink: '#f5f5f5'
  orbit-muted: '#708499'
  orbit-line: '#0f1a24'
  orbit-accent: '#2aabee'
  orbit-accent-text: '#ffffff'
  orbit-selected: '#2b394a'
  orbit-incoming: '#182533'
  orbit-outgoing: '#2b5278'
  orbit-outgoing-ink: '#ffffff'
  orbit-warn: '#e0b252'
  orbit-warn-bg: '#2a2618'
  orbit-error: '#e35d6a'
  orbit-error-bg: '#2c1a1e'
  orbit-good: '#4fae4e'
  orbit-control: '#242f3d'
  orbit-name: '#ffffff'
  orbit-preview: '#8b9aab'
  orbit-preview-unread: '#dfe6ed'
  orbit-time: '#708499'
  orbit-counter: '#2aabee'
  orbit-counter-ink: '#ffffff'
  orbit-primary-ink: '#ffffff'
  orbit-control-ink: '#8b9aab'
typography:
  title-compact:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 25px
    fontWeight: 650
    lineHeight: 1.2
    letterSpacing: -.03em
  title-list:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 26px
    fontWeight: 650
    lineHeight: 1.2
    letterSpacing: -.03em
  body-message:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 14px
    lineHeight: 1.6
  body-preview:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 15px
    lineHeight: 1.46
  label:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 11px
  label-button:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 13px
    fontWeight: 600
  label-identity:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 11px
    fontWeight: 600
    lineHeight: 14px
  identifier:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 11px
    lineHeight: 1.7
  orbit-title-compact:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 26px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: -.04em
  orbit-label-identity:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 11.5px
    fontWeight: 600
    lineHeight: 15px
    letterSpacing: -.02em
  orbit-body-preview:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 15px
    fontWeight: 400
    lineHeight: 1.52
    letterSpacing: -.015em
  orbit-label-time:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 10.5px
    lineHeight: 13px
    letterSpacing: -.02em
  orbit-label-navigation:
    fontFamily: JetBrains Mono, ui-monospace, Consolas, monospace
    fontSize: 10.5px
    fontWeight: 450
    lineHeight: 14px
rounded:
  field: 10px
  control: 12px
  compact-avatar: 13px
  row: 14px
  bubble: 16px
  composer: 18px
  orbit-avatar: 50%
  orbit-counter: 999px
  dialog: 24px
  compact-search: 13px
spacing:
  tight: 5px
  compact: 8px
  control: 12px
  row: 16px
  panel: 20px
  sheet: 24px
  desktop: 32px
components:
  button-primary:
    backgroundColor: '{colors.lumen-accent}'
    textColor: '{colors.lumen-accent-text}'
    typography: '{typography.label-button}'
    rounded: '{rounded.control}'
    padding: 12px 18px
  button-secondary:
    backgroundColor: '{colors.lumen-selected}'
    textColor: '{colors.lumen-ink}'
    typography: '{typography.label-button}'
    rounded: '{rounded.control}'
    padding: 12px 18px
  button-icon:
    textColor: '{colors.lumen-muted}'
    rounded: '{rounded.control}'
    height: 44px
    width: 44px
  field:
    backgroundColor: '{colors.lumen-side}'
    textColor: '{colors.lumen-ink}'
    rounded: '{rounded.field}'
    padding: 12px
  filter-active:
    backgroundColor: '{colors.lumen-accent}'
    textColor: '{colors.lumen-accent-text}'
    rounded: '{rounded.control}'
    height: 44px
  navigation-active:
    backgroundColor: '{colors.lumen-accent}'
    textColor: '{colors.lumen-accent-text}'
    rounded: '{rounded.row}'
    width: 56px
  chat-row-compact:
    rounded: '{rounded.row}'
    padding: 9px 10px
  bubble-incoming:
    backgroundColor: '{colors.lumen-incoming}'
    textColor: '{colors.lumen-ink}'
    typography: '{typography.body-message}'
    rounded: 16px 16px 16px 5px
    padding: 13px 17px
  composer:
    backgroundColor: '{colors.lumen-control}'
    rounded: '{rounded.composer}'
    padding: 8px 8px 8px 18px
  orbit-button-icon:
    textColor: '{colors.orbit-control-ink}'
    rounded: '{rounded.control}'
    height: 44px
    width: 44px
  orbit-chat-row-compact:
    rounded: '{rounded.row}'
    padding: 10px 10px
  orbit-avatar:
    rounded: '{rounded.orbit-avatar}'
    size: 48px
  orbit-navigation:
    typography: '{typography.orbit-label-navigation}'
    padding: 8px 12px max(10px,env(safe-area-inset-bottom))
  unread-indicator:
    backgroundColor: '{colors.lumen-accent}'
    rounded: 6px
    height: 14px
    width: 14px
  orbit-unread-indicator:
    backgroundColor: '{colors.orbit-counter}'
    rounded: '{rounded.orbit-counter}'
    height: 14px
    width: 14px
  theme-choice:
    backgroundColor: '{colors.lumen-side}'
    textColor: '{colors.lumen-ink}'
    rounded: '{rounded.row}'
    height: 72px
  orbit-button-primary:
    backgroundColor: '{colors.orbit-accent}'
    textColor: '{colors.orbit-primary-ink}'
    typography: '{typography.label-button}'
    rounded: '{rounded.control}'
    padding: 12px 18px
---

# Design System: ME55

## Overview

**Creative North Star: "One interface. Two lights."**

One shared Russian messenger interface for the Windows and Android Tauri 2 application. Lumen is raised porcelain with cobalt actions; Orbit is nearly black cool-green forest glass, with diffuse light, soft shadows and slight elevation. Local JetBrains Mono and official VK icons give both themes the same voice.

This is the application record of the user-approved themes in `prototypes/me55-3921`, not a new visual direction. The runtime fills the viewport and selects themes in Profile. Prototype studio controls, device frames and scenario selectors are not application components. Theme primitives live in this frontmatter; material gradients and state treatments are described by `dist/materials.css` and the sidecar snippets. `dist/messenger.css` has the final runtime overrides.

**Key Characteristics:**
- Compact Chats toolbar and three-line mobile previews.
- Pinned local Cyrillic variable font and official VK geometry.
- Name above the mobile chat avatar, timestamp below, unread indicator on its left edge.
- Raised porcelain Lumen; softly elevated forest-glass Orbit.
- One viewport-filling shell shared by Windows and Android.

**The Shared Structure Rule.** Theme changes preserve actions, conversation content, hierarchy and drafts. Choose between the two approved materials without changing the product's structure.

## Colors

The frontmatter records the two approved semantic palettes. Reuse their roles rather than introducing a third palette; exact translucent gradients remain material treatments in the stylesheet and sidecar.

### Primary

Lumen uses cobalt for primary actions, selected compact filters and outgoing messages. Orbit uses pale desaturated green for primary actions with dark green text; its action gradient is distinct from the quiet green tint used for selections. Orbit unread indicators use the subdued counter green, not the bright primary-action treatment.

### Secondary

Warm warning, soft red error and muted green connection roles convey functional state. Keep their labels explicit: connection color describes the local node's connections, not a contact's presence.

### Neutral

Lumen layers pale blue-white porcelain under dark blue-gray text. Orbit layers nearly black cool-green surfaces under lighter names and softer previews. Unread previews brighten slightly; timestamps and inactive tabs remain muted. Translucent Orbit header and navigation layers let the static ambient light continue through the interface.

**The Status Truth Rule.** Message metadata describes only the status exposed by the runtime. “Сохранено на устройстве” means local storage; neither a clock, an unread indicator nor a connection color establishes recipient delivery or reading.

## Typography

Both themes use the locally bundled variable JetBrains Mono WOFF2, weights 100–800, with full Cyrillic including Ё/ё. The source is pinned to JetBrains/JetBrainsMono commit `19371302b95d218af43299bce79ddbddd0bc364d`; the bundled font's SHA-256 is `31ec365b93e4bad6f202ce23352a56d01ca4462b2afc782ed2cf6fa42ca9ac0e`. `font-display: swap` permits the declared monospace fallback while loading. Ligatures and synthetic font faces are disabled. No external font request is needed.

The hierarchy is functional and compact: list and toolbar titles, centered identity labels, readable conversation text, softer preview text and quiet tabular metadata. The unprefixed frontmatter roles describe Lumen. Orbit compact roles preserve the approved slightly stronger name and looser preview line height. Conversation text stays at the shared message scale; long messages, PeerIds and user-supplied names must wrap or truncate without widening the shell.

Interface glyphs come from the bundled official VKCOM/icons source, pinned to commit `750d7af55c69a1299923d6422b0f04c21fe60aaa`. Preserve original 28px viewBoxes and inline SVG geometry with `currentColor`; there is no React or CDN dependency. Runtime assets are `dist/assets/vk-icons.js` and `dist/assets/fonts/JetBrainsMono-Variable.woff2`. Source commits, hashes and licenses are recorded in `dist/assets/SOURCES.json` and `dist/assets/licenses/`.

**The Local Voice Rule.** Keep JetBrains Mono, its Cyrillic coverage and the official VK icon shapes local. Never substitute a display font, text glyph or unrelated icon family for these approved assets.

## Layout

The runtime shell occupies the full dynamic viewport, with no exterior margin, maximum width, rounded device frame or outer shell shadow. The wide layout uses a navigation rail, inbox and conversation grid (76px / 304px / remaining width); at the 1100px viewport breakpoint the first two columns become 68px and 275px. Scroll inside the list or conversation while navigation and composer stay in the application shell.

At the 760px viewport breakpoint the shell becomes one column. Navigation moves to the bottom; opening a conversation replaces the list and hides bottom navigation. The container styles use the same 760px compact threshold. These are runtime measurements, superseding the prototype document's older 650px value.

In the compact Chats list, one toolbar row holds Чаты, Все, unread, add and search. Search expands from the right to replace those controls; the hidden controls become inert and focus moves into the input. Closing search restores focus. Keep the 60px identity column: name above avatar, timestamp below, and up to three preview lines to its right. Lumen rows have a 96px minimum height with a 42px avatar; Orbit rows have a 104px minimum height, a 48px circular avatar and a 14px content gap. The unread indicator is a 14px dot overlapping the avatar's left edge, not a numeric message count.

The Orbit compact header has a 66px minimum height and its bottom bar a 74px minimum height. Respect top and bottom safe-area insets; the mobile composer remains above the bottom inset. Compact conversation bubbles may use up to 90% of the message column; wide-layout bubbles use up to 77%, with the content column capped at 720px. At 370px and below, the conversation header reduces identity detail to preserve room for actions.

Theme selection is a two-column control in Profile. The initial preference follows the OS color scheme when no local choice exists; subsequent choices persist locally. This shared webview layout targets Windows and Android and does not establish Android background or process-recreation reliability.

## Elevation & Depth

Lumen uses raised porcelain, upper-left edge light and soft lower-right cast shadows. Orbit uses diffuse static radial light, hairline reflections and small cast shadows: controls, avatars and messages sit only slightly above their surfaces. The ambient light radius is 670px on desktop and 420px at phone widths. The viewport shell itself has no cast shadow; dialogs and inner controls retain their material depth.

The Orbit header and bottom bar are translucent. Compact glass uses `blur(12px) saturate(105%)` only where supported; translucent gradients remain the fallback. The background has no continuous animation or full-surface blur. Exact shadow values are extensions in `.impeccable/design.json`.

**The Light Touch Rule.** Use soft ambient light, hairline reflections and slight elevation in Orbit; avoid deep inset shadows and hard embossed edges.

## Shapes

Use the recorded small family of gently rounded fields, controls, rows, bubbles, composers and dialogs. Message bubbles have an asymmetric lower corner to show direction; do not add decorative tails. The viewport shell has square outer corners, even though dialogs remain rounded.

Orbit chat avatars are circular with a fine inner edge. Lumen compact avatars retain their rounded-square silhouette. Runtime unread dots inherit each theme's approved color and left-edge position, with a surrounding edge that separates them from the avatar; do not restore the prototype's numeric badge.

## Components

### Buttons and filters

Primary actions are confident and tactile with a 48px minimum height. Icon and compact controls retain 44px targets. Lumen uses raised porcelain for supporting controls and cobalt material for selected controls. Orbit icon controls are nearly transparent with a fine reflection; selected filters gain a quiet green tint. Disabled controls dim and suppress interaction. Preserve visible focus outlines and state labels.

Lumen press feedback moves controls down 1px and scales them to .97. Orbit controls move down 1px and scale to .985; navigation scales to .985 and rows to .997. Ordinary color and material transitions use the recorded short timings; they do not animate ambient light.

### Fields and search

Contact/profile fields retain a restrained stroke and rounded corners. Lumen fields use the approved shallow pressed material; Orbit fields use a flat dark-green fill without a recessed shadow. Search and composer use their theme's soft gradient and a visible focus-within ring. The compact search reveal takes 250ms and must preserve keyboard focus and inert-state behavior.

### Navigation and theme choice

Wide layouts use labeled rail controls; compact layouts use bottom tabs with a visible current section. Orbit idle tabs remain transparent, with a quiet highlighted active item. Theme choices in Profile show both names and a material swatch, with an outline on the pressed choice; theme color alone must not be the only selection cue.

### Settings

"Профиль" keeps the common shell: the middle column is the list of sections with one current item, the right pane holds the open section in bordered cards (`dist/settings.css`). At 760px and below the list and the section are separate screens, and Back returns to the same item. The section heading appears once, in the pane header. Two-option choices (connection, theme) are cards with a check and an accent border on the chosen one, never colour alone. Theme previews use the fixed colours of the theme they name. Small secondary text in Orbit settings uses `orbit-preview` (#8b9aab), because `orbit-muted` is too dim on panels. All other colours come from the shared variables, so an imported theme applies here too.

Live status is redrawn only when it changed, so the name field, focus and an opened list survive a refresh. A warning about a key sits between the conversation header and the messages and cannot be dismissed: it disappears when its reason does.

### Chat rows and unread indicators

Preserve the mobile identity stack and three-line preview. Unread is a local incoming-message indicator, displayed as a left-edge dot with an accessible “новые сообщения” label. Selected and hover states use the theme's existing subtle materials. Names, previews and identifiers must display escaped user content; review fixtures and test contact names are not application copy.

### Messages and composer

Align incoming messages to the left and outgoing messages to the right, keeping author and timestamp separate from the bubble. Metadata reports local saved state explicitly. The composer keeps a flexible multiline textarea and an explicit send control, disables sending when empty or pending, and retains drafts when storage fails. Error text stays next to the composer instead of replacing the draft.

The shared motion vocabulary includes 240ms conversation entry and 220ms message entry. OS reduced-motion preference and Profile's “Меньше движения” setting disable animations and transitions. Focus feedback remains visible when motion is reduced. Sidecar examples are isolated visual samples and do not call the Tauri transport.

## Do's and Don'ts

### Do
- Do preserve the approved Lumen and Orbit materials and their shared Russian interface.
- Do keep mobile names above avatars, timestamps below and unread dots on the avatar's left edge.
- Do respect safe-area insets, reduced motion and visible keyboard focus.
- Do keep the pinned font, official VK icons, source manifest and licenses local.
- Do describe local saved state and actual node connections without implying recipient presence or receipts.
- Do use the running application and current code as authority for the shipped interface.

### Don't
- Don't restore Vector or introduce a third theme during this integration.
- Don't restore deep recessed shadows or harsh bevels in Orbit.
- Don't bring the prototype studio, device frame or scenario selector into the runtime shell.
- Don't replace runtime unread dots with synthetic counts or use review fixture names as product copy.
- Don't automatically open a visible browser or Codex browser tab; provide a preview link and use background checks without a browser interface.
- Don't claim delivered/read receipts or complete Android background reliability from this visual integration.
