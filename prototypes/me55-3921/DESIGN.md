---
name: ME55 3921 prototype — Lumen and Orbit
description: Prototype-local record of one Russian messenger interface in raised light porcelain and nearly black cool-green forest glass with slight elevation.
colors:
  lumen-canvas: "#e9ecf3"
  lumen-surface: "#fafbfe"
  lumen-side: "#f2f4f9"
  lumen-ink: "#192232"
  lumen-muted: "#596477"
  lumen-line: "#dfe3ed"
  lumen-accent: "#334de8"
  lumen-accent-text: "#fff"
  lumen-selected: "#e5eafa"
  lumen-incoming: "#fff"
  lumen-outgoing: "#334de8"
  lumen-outgoing-ink: "#fff"
  lumen-warn: "#8b500b"
  lumen-warn-bg: "#fff1d9"
  lumen-error: "#ac3342"
  lumen-error-bg: "#fce8eb"
  lumen-good: "#247263"
  lumen-control: "#fff"
  lumen-chat-row-light: "#e7f1e8"
  lumen-chat-row-dark: "#d5e5d9"
  orbit-canvas: "#071614"
  orbit-surface: "#0a1d1a"
  orbit-side: "#0c211d"
  orbit-ink: "#e5eee8"
  orbit-muted: "#94afa2"
  orbit-line: "#243d32"
  orbit-accent: "#b7d6c3"
  orbit-accent-text: "#10281c"
  orbit-selected: "#1b3529"
  orbit-incoming: "#12291f"
  orbit-outgoing: "#254431"
  orbit-outgoing-ink: "#e3eee4"
  orbit-warn: "#e7cd9f"
  orbit-warn-bg: "#2b2b1e"
  orbit-error: "#eebbbb"
  orbit-error-bg: "#342825"
  orbit-good: "#a3c4af"
  orbit-control: "#172e23"
  orbit-chat-row-light: "#1b3a2d"
  orbit-chat-row-dark: "#102b22"
  orbit-name: "#d7e5dc"
  orbit-preview: "#b5c9bc"
  orbit-preview-unread: "#c5d7c9"
  orbit-time: "#90ab9c"
  orbit-counter: "#3d624d"
  orbit-counter-ink: "#eaf4e9"
  orbit-primary-ink: "#10291b"
  orbit-control-ink: "#b5cbbd"
typography:
  title-compact:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "25px"
    fontWeight: 650
    lineHeight: 1.2
    letterSpacing: "-.03em"
  title-list:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "26px"
    fontWeight: 650
    lineHeight: 1.2
    letterSpacing: "-.03em"
  body-message:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "14px"
    lineHeight: 1.6
  body-preview:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "15px"
    lineHeight: 1.46
  label:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "11px"
  label-button:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 600
  label-identity:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: "14px"
  identifier:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "11px"
    lineHeight: 1.7
  orbit-title-compact:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "26px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-.04em"
  orbit-label-identity:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "11.5px"
    fontWeight: 600
    lineHeight: "15px"
    letterSpacing: "-.02em"
  orbit-body-preview:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.52
    letterSpacing: "-.015em"
  orbit-label-time:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "10.5px"
    lineHeight: "13px"
    letterSpacing: "-.02em"
  orbit-label-navigation:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "10.5px"
    fontWeight: 450
    lineHeight: "14px"
rounded:
  field: "10px"
  control: "12px"
  compact-avatar: "13px"
  row: "14px"
  bubble: "16px"
  composer: "18px"
  mobile-shell: "22px"
  shell: "24px"
  orbit-avatar: "50%"
  orbit-counter: "999px"
spacing:
  tight: "5px"
  compact: "8px"
  control: "12px"
  row: "16px"
  panel: "20px"
  sheet: "24px"
  desktop: "32px"
components:
  button-primary:
    backgroundColor: "{colors.lumen-accent}"
    textColor: "{colors.lumen-accent-text}"
    typography: "{typography.label-button}"
    rounded: "{rounded.control}"
    padding: "12px 18px"
  button-secondary:
    backgroundColor: "{colors.lumen-selected}"
    textColor: "{colors.lumen-ink}"
    typography: "{typography.label-button}"
    rounded: "{rounded.control}"
    padding: "12px 18px"
  button-icon:
    textColor: "{colors.lumen-muted}"
    rounded: "{rounded.control}"
    height: "44px"
    width: "44px"
  field:
    backgroundColor: "{colors.lumen-side}"
    textColor: "{colors.lumen-ink}"
    rounded: "{rounded.field}"
    padding: "12px"
  filter-active:
    backgroundColor: "{colors.lumen-accent}"
    textColor: "{colors.lumen-accent-text}"
    rounded: "{rounded.control}"
    height: "44px"
  navigation-active:
    backgroundColor: "{colors.lumen-accent}"
    textColor: "{colors.lumen-accent-text}"
    rounded: "{rounded.row}"
    width: "56px"
  chat-row-compact:
    rounded: "{rounded.row}"
    padding: "9px 10px"
  bubble-incoming:
    backgroundColor: "{colors.lumen-incoming}"
    textColor: "{colors.lumen-ink}"
    typography: "{typography.body-message}"
    rounded: "16px 16px 16px 5px"
    padding: "13px 17px"
  composer:
    backgroundColor: "{colors.lumen-control}"
    rounded: "{rounded.composer}"
    padding: "8px 8px 8px 18px"
  orbit-button-icon:
    textColor: "{colors.orbit-control-ink}"
    rounded: "{rounded.control}"
    height: "44px"
    width: "44px"
  orbit-chat-row-compact:
    rounded: "{rounded.row}"
    padding: "10px 10px"
  orbit-avatar:
    rounded: "{rounded.orbit-avatar}"
    size: "48px"
  orbit-unread:
    backgroundColor: "{colors.orbit-counter}"
    textColor: "{colors.orbit-counter-ink}"
    rounded: "{rounded.orbit-counter}"
    height: "18px"
    padding: "0 5px"
  orbit-navigation:
    typography: "{typography.orbit-label-navigation}"
    padding: "8px 12px max(10px,env(safe-area-inset-bottom))"
---

# Design System: ME55 3921 prototype

## Overview

**Creative North Star: "One interface. Two lights."**

One shared Russian messenger layout. Lumen is raised porcelain with cobalt actions; Orbit is nearly black cool-green forest glass, with diffuse light, soft shadows and slight elevation. Local JetBrains Mono and official VK icons give both themes the same voice. This record applies only to the standalone prototype.

**Key Characteristics:**
- Compact toolbar and three-line previews.
- Local Cyrillic variable font and official VK geometry.
- Unread counters overlap the avatar on its left.
- Raised porcelain Lumen; softly elevated forest-glass Orbit.

**The Shared Structure Rule.** Theme changes preserve actions, content and state. Preserve the exact Russian text, conversation content, hierarchy and layout.

## Colors

The frontmatter records semantic colors; gradients, translucent layers and state treatments come from `materials.css` and the sidecar snippets. Lumen entries remain as recorded before this Orbit refinement.

### Primary
Lumen keeps cobalt actions. Orbit uses pale desaturated green for primary actions and quiet green selections; primary buttons use dark text over a light green gradient. Unread counters use a subdued medium green, separate from the primary action treatment.

### Secondary
Warm warning, soft red error and muted green connection colors remain functional status cues.

### Neutral
Orbit layers nearly black cool-green surfaces under lighter names and softer previews. Unread previews brighten slightly. Timestamps and inactive tabs remain muted. Translucent header and navigation layers let the static ambient light continue through the interface.

## Typography

Both themes use the locally bundled variable JetBrains Mono WOFF2 (weights 100–800), with full Cyrillic including Ё/ё. Ligatures are disabled; `font-display:swap` permits the monospace fallback while loading. No installed font or external font request is required.

The existing unprefixed compact type tokens describe Lumen. Orbit compact roles have their own tokens: title (26px, 600), name (11.5px, 600, 15px line height), preview (15px, 400, 1.52 line height), time (10.5px, 13px line height), and navigation (10.5px, 450; active weight 550). Names are slightly stronger and lighter than previews. Conversation text stays at the shared 14px scale.

The 27 interface glyphs are bundled from official VKCOM/icons with their original 28px viewBoxes, inline SVG and `currentColor`; no React or CDN dependency. Source commits, hashes and licenses live in `assets/SOURCES.json` and `assets/licenses/`.

## Layout

Both themes alternate conversation backgrounds, starting light green. Lumen uses `#e7f1e8` / `#d5e5d9`; Orbit uses `#1b3a2d` / `#102b22`. Button-type parity ignores section headings and restarts after filtering/search. Selected, hover and pressed rows retain the green base. This applies to the Chats list at phone and desktop sizes.

Desktop retains navigation, list and conversation side by side. At the 650px app-container breakpoint, phone controls form one row: Чаты, Все, unread, add and search. Search expands left to replace those controls; they become inert, focus enters the field, and closing restores focus.

Orbit keeps the 60px identity column, with the name above a circular avatar and time below it. Rows have a 104px minimum height, 14px gap and 10px padding; the right side retains up to three preview lines. Unread counters are positioned at `left:-7px; top:3px` inside the avatar wrapper. The compact header has a 66px minimum height; the bottom bar has a 74px minimum height with safe-area padding. Lumen retains its previous compact geometry, including its 42px avatar.

## Elevation & Depth

Lumen retains its raised porcelain, upper-left edge light and soft lower-right cast shadows. Orbit uses diffuse static radial light, fine edge reflections and small cast shadows. Its main light radius is 670px on desktop and 420px on phone. Controls, avatars and messages sit only slightly above their surfaces; there are no deep carved wells or sharp bevels.

The Orbit header and bottom bar are translucent. Compact glass uses `blur(12px) saturate(105%)` only where supported; the translucent gradients remain as fallback. The background itself has no continuous animation or full-surface blur. Exact shadow and motion values are in the sidecar.

**The Light Touch Rule.** Use soft ambient light, hairline reflections and slight elevation in Orbit; avoid deep inset shadows and hard embossed edges.

## Shapes

Orbit chat avatars are circular (48px) with a fine inner edge. Unread badges are small rounded capsules (18px high). Rows retain gently rounded corners (14px), compact controls use 13px corners, and other icon buttons keep 12px corners. Lumen's shapes are unchanged.

## Components

Orbit icon controls retain 44px touch targets and a nearly transparent material; selected filters gain a quiet green tint. Primary actions retain 48px minimum height. Navigation uses transparent idle items and a subtle highlighted active item, with a 54px minimum item height on phone. Search and composer use soft translucent green gradients; form fields use a restrained border without a recessed shadow.

Pressing Orbit controls moves them 1px and scales them to .985; navigation scales to .985 and chat rows to .997. Overridden icon, filter, secondary, navigation and row transform transitions use 160ms; primary/send controls retain the shared 140ms transition. Search reveal remains 250ms, conversation entry 240ms and message entry 220ms. OS reduced-motion preference and the profile motion setting disable animations and transitions. Visible outlines and container focus rings remain.

Source verification is recorded in `.private/verification-refined-orbit.md` and `.private/refined-orbit-contrast.json`: conservative calculated contrast includes preview 6.75:1, name 9.04:1, time 4.76:1, inactive navigation 4.99:1 and unread badge 6.10:1. These are source calculations, not visual or device verification. Earlier screenshots are historical; current rendered appearance awaits user inspection.

## Do's and Don'ts

### Do
- Do preserve the exact Russian text, content, hierarchy and shared layout.
- Do keep unread counters on the avatar's left edge.
- Do respect reduced motion and visible focus.
- Do keep third-party assets and licenses local.

### Don't
- Don't restore Vector.
- Don't restore deep recessed shadows or harsh bevels in Orbit.
- Don't open or manipulate a browser automatically; give the user a normal preview link.
- Don't reuse old screenshots as current visual evidence.
