# Accessibility implementation and verification

The UI targets WCAG 2.2 Level A and AA. The criteria used for implementation and testing are published by the W3C: https://www.w3.org/WAI/WCAG22/quickref/ . This document records implementation and test scope; it is not an ADA compliance certification.

## Interaction design

- Saved people open conversations directly; connection settings have a separate Details control.
- Drafts are maintained separately for each saved person while the app is open, including navigation to connection setup. They are not persisted to disk. Reloading or closing the app can discard drafts.
- Narrow windows use a chat-list/conversation layout with a Back control, rather than hiding the list permanently.
- Native buttons, labels, radio controls, and checkboxes support keyboard activation. Clickable connection and group cards are native buttons.
- Ctrl+K or Cmd+K focuses people search. The skip link moves focus to the conversation/content area. Navigation updates focus, and Escape dismisses advanced tools.
- Dialogs have accessible names, trap Tab focus, close with Escape when dismissible, and restore focus to their launching control.
- Form hints are associated with their controls. Message areas expose live logs; status messages are announced politely. Focus indicators and selected states do not rely on color alone.
- Reduced motion and Windows forced-color settings are supported. Inter and JetBrains Mono are bundled locally; typography does not require a network request.

## Automated evidence

`npm run test:desktop` runs the production UI inside an isolated Electron profile. It uses axe-core with WCAG 2 A/AA, 2.1 AA, and 2.2 AA tags, without disabling violation rules. A detected violation fails the test.

The tested states include identity/network setup, a saved conversation, the connection-details dialog, all four connection methods, every main workspace page, compact layouts, 320-pixel message-list/conversation layouts, and message navigation in light, midnight, and high-contrast themes. The same run checks search, draft retention, dialog focus, Back navigation, and layout overflow. Evidence is written to `test-results/redesign/accessibility.json`. Incomplete axe checks are retained in that report for manual review.

These scans use an offline fixture contact and do not cover every dynamic message, transfer, authentication, or media-device state. Midnight coverage includes messaging navigation and Settings; high-contrast scans cover messaging navigation; it is not a claim that every view in every theme has been independently audited.

## Manual release requirements

Before claiming broader accessibility conformance, test the real app with NVDA and Windows Narrator, keyboard-only operation, 200% browser zoom, 400% reflow, Windows high contrast, and supported assistive input. Validate incoming messages, reconnects, file offers, failure announcements, and dialogs with real peers. Review all automated incomplete checks.

Live audio/video calling currently has no built-in live-caption or transcription workflow. Accessible live-media alternatives and their privacy implications require further design and verification. No claim of complete ADA compliance or independent accessibility certification is made.

## Layout regression coverage

Desktop checks inspect control text bounds, input line height, toggle-track separation, and conversation-header collisions. They exercise long contact names and multiline drafts at 320, 640, 820, 1024, and 1380 CSS pixels with 100% and 160% text size. Large pasted drafts must scroll inside a bounded composer, and short drafts must shrink again. Settings tabs use associated tab/panel IDs, roving focus, and Arrow Left/Right/Home/End activation. Internal Settings links select Network before focusing their destination. Narrow tab strips scroll the focused tab into view, including at 320 CSS pixels and 160% text size. These checks supplement the manual requirements above.

Settings search and its empty-result state are included in the automated scans. Integration checks cover conversation arrow/Home/Enter navigation, outside popover dismissal, tab-switching and filter preservation of unsaved preferences, and an actual Ctrl+S save to the isolated native profile. Search indexes labels and descriptions rather than input values.

Search-field geometry and uniform focused borders are checked in light and midnight themes at 100%, 125%, 150%, and 200% device scale. Focused and unfocused screenshots for both search fields are written to 	est-results/redesign/focus/. Device scaling is separate from the browser-zoom and assistive-technology checks required above.
