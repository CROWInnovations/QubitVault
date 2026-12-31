# How to Prompt Gemini 4 Carbon to Replicate This Exact UI Style

Copy and paste the prompt template below (replacing the bracketed `[APP NAME]` / `[TOOLBAR ACTIONS]` placeholders with your app's details) whenever you want **Gemini 4 Carbon** to build a clean, modern desktop or web utility UI modeled on **`Qubit Vault post-quantum encryption UI.png`** and **`QubitVault.html`**.

---

## Copy-Paste Prompt for Gemini 4 Carbon

```text
Build a native cross-platform desktop UI for [APP NAME] using a clean Light-First Split Explorer + Contextual Task Pane layout (with a 1-click Light/Dark mode icon button in the top-right header). Follow this exact visual and structural contract:

1. 4-ROW SHELL GEOMETRY (NO CARD BOXES, NO CLUTTERED CONTROL WALLS):
   - Top Brand Header (~120–140 px tall, full width, #FFFFFF background in Light mode, 1px #DFE3ED bottom border):
     Display the wide panoramic brand banner flush-left/center, and place only compact text/icon utility actions on the far right: [Light/Dark Moon-Sun Icon], "Settings", and "About" (which opens a clean modal popup).
   - Labeled Icon Action Toolbar (78 px tall, #FAFBFE background, 1px #DFE3ED bottom border):
     Horizontal toolbar of 84 px wide icon-over-label buttons (27 px crisp vector outline icons with distinct semantic accent colors + 13 px semibold labels below). Separate logical button groups with thin 38 px vertical 1px #DFE3ED dividers. Highlight the active toolbar command with a soft lavender pill (#EEE9FF fill, #5326BA text, 7 px radius).
     Toolbar commands: [Add, Extract, Test | Browse, Checksum | USB vault, Keys, Tools].
   - Split Main Workspace (1fr Left Content Table + 400 px Right Contextual Task Pane, collapsing the right pane to a drawer below 960 px window width):
     * Left Workspace (#FFFFFF background):
       - 48 px Breadcrumb & Search Bar (1px #DFE3ED bottom border): Up/Back arrow button, gold folder icon, clickable folder breadcrumb trail, and a right-aligned "Search files" input (185–210 px wide).
       - Clean Data/File Table: 37 px #F7F8FC header row ([Checkbox], Name, Type, Size, Modified — all sortable) and 48 px items rows separated only by subtle 1px #EDF0F5 horizontal lines (never heavy grid boxes). Selected rows highlight in soft lavender (#F1EDFF) with #683AD7 checkboxes and colored file-type vector icons.
       - Bottom Selection Summary Bar: Soft #F5F6FB rounded bar (8 px radius, 20 px outer margin) showing "<N> selected · <Size>" on the left and a "Clear selection" action on the right.
     * Right Contextual Task Pane (400 px wide, #FAFBFE background, 1px #DFE3ED left border, 22 px × 24 px padding, independent vertical scroll):
       - Show ONLY the active toolbar command's form — never dump every feature of the program onto one crowded screen.
       - Start with a 21 px bold task heading and a 13 px muted 1-sentence helper description.
       - Display only the 3–5 primary controls by default (13 px medium labels above 36 px white inputs/dropdowns with 1px #CCD3E1 borders and 6 px radius).
       - Tuck advanced/power-user settings inside clean inline disclosure toggles ("▸ Compression options", "▸ Encryption options") styled as 13 px #5432AF semibold text links with zero outer boxes.
       - Separate logical groups inside the right pane with a flat 1px #DFE3ED horizontal line (<hr>), never square/rounded group boxes.
       - Use a soft #EEE9FF (#4E319A text, 7 px radius) inline note pill for short contextual guidance.
       - Pin ONE full-width high-contrast primary CTA button (#683AD7 background, #FFFFFF bold text, 42 px height, 7 px radius) at the bottom of the task form.
   - Bottom Status & Attribution Bar (36–38 px tall, #F7F8FC background, 1px #DFE3ED top border):
     Left: "<App Name> <Version>". Center: required license/creator attribution centered horizontally. Right: live verified status readout.

2. PROGRESSIVE DISCLOSURE & STEP DIALOGS:
   - Never ask for passwords or destructive confirmations inline on a crowded form; collect passphrases (with confirm + show/hide toggle) and destructive drive/overwrite confirmations in a clean 420–480 px modal step dialog when the user clicks the primary action button.
   - Preserve non-secret form choices when switching between toolbar tabs, and never pre-fill or ship fake sample rows in the real application.

3. LIGHT & DARK PALETTE TOKENS:
   - Light Mode (Default): Canvas #FFFFFF, Pane/Toolbar #FAFBFE, Sub-bar/Footer #F7F8FC, Hairlines #DFE3ED, Row dividers #EDF0F5, Input border #CCD3E1, Primary ink #20283D, Secondary ink #58667F, Primary accent #683AD7 (hover #5324B4), Active/Note pill #EEE9FF, Selected row #F1EDFF, Destructive red #DC2626.
   - Dark Mode (via Header Moon/Sun Icon): Canvas #0F1420, Pane/Toolbar #151C2C, Sub-bar/Footer #121826, Hairlines #253047, Row dividers #1C2538, Input border #33415E, Primary ink #EEF2FF, Secondary ink #94A3B8, Primary accent #7C4DFF, Active/Note pill #261E47, Selected row #221B40.
```

---

## Quick Checklist of Key Phrases That Steer Gemini 4 Carbon Best

If you ever want to describe this layout in **one short paragraph** without pasting the full spec, tell Gemini 4 Carbon:

> *"Use a **Light-First Split File-Explorer + 400px Right Contextual Task Inspector** layout (`#FFFFFF` canvas, `#FAFBFE` toolbar and right inspector, `1px #DFE3ED` flat hairlines, `#683AD7` primary button, `#F1EDFF` row selection, plus a Light/Dark icon toggle in the top-right header). Put the full-width brand banner in the top header with `Settings` and `About` on the right, a `78px` colored-icon toolbar underneath (`Add`, `Extract`, `Test`, `Browse`, `Checksum`, `USB vault`, `Keys`, `Tools`), a live sortable checkbox file list with breadcrumbs, search, and selection summary on the left, and only the active tool's primary fields on the right—tucking advanced settings inside `▸ Options` expandable links with **zero card boxes** and collecting passwords/confirmations in a clean modal step."*
