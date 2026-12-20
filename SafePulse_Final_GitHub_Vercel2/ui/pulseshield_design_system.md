---
name: "PulseShield Design System"
description: "High-trust, calm, WCAG AA+ emergency alert and automated responder dispatch mobile UI system in Light and Midnight Navy Dark modes."
---

## Overview

PulseShield is an AI-powered multi-trigger emergency alert and automated responder dispatch mobile application (built in Flutter for iOS and Android). The design system balances **authoritative institutional trust** with **calm, zero-friction legibility under acute stress**. Every screen is engineered to be scannable in under two seconds: generous whitespace, clear typographic hierarchy, unmistakable primary SOS affordances, and strict semantic color discipline.

- **Target Audience:** Everyday commuters, families, and solo travelers (localized for Pakistan, including Rescue 1122 and Police emergency dispatch).
- **Design Style:** Modern, high-trust institutional utility (Material 3 / Apple HIG inspired), using crisp surfaces, subtle slate borders, and disciplined semantic color coding.
- **Strict Constraints:** No neon cyberpunk glows, no rainbow gradients, no glassmorphic backdrop-blur, no cartoon illustrations, no emojis as icons, and no arbitrary colors outside the Deep Navy, Crimson Red, Emerald Green, and Slate palette.

## Colors

The color system is anchored to the PulseShield shield-and-pulse emblem:

- **Primary Trust (`#0B1B3B` / `#1E3A5F`):** Deep Navy Blue establishes authority, reliability, and calm focus for navigation, headings, and primary trust controls.
- **Emergency SOS (`#DC2626` / `#EF4444`):** Vibrant Crimson Red is reserved **strictly** for emergency triggers, active SOS countdowns, critical impact alerts, and high-urgency dispatch states.
- **Protected / Safe (`#16A34A`):** Emerald Green communicates active sensor protection, verified safety status, and delivered responder confirmations.
- **Light Mode:** Pure white (`#FFFFFF`) cards on a cool-gray (`#F4F7FB`) canvas with subtle slate borders (`#D8E2EF`), deep navy headings (`#0B1B3B`), and dark charcoal body text (`#1F2937`).
- **Dark Mode:** True-to-brand midnight navy surfaces (`#070F1F` background, `#0F1C33` cards, `#1E3A5F` hairline borders) with high-contrast off-white text (`#F8FAFC`), muted slate secondary text (`#94A3B8`), and `#EF4444` crimson accents engineered for low-light emergencies and AMOLED readability.

```yaml
colors:
  brand-navy: "#0B1B3B"
  brand-navy-mid: "#1E3A5F"
  sos-crimson: "#DC2626"
  sos-crimson-bright: "#EF4444"
  safe-emerald: "#16A34A"
  light:
    primary: "#0B1B3B"
    on-primary: "#FFFFFF"
    primary-container: "#E6EEF8"
    on-primary-container: "#0B1B3B"
    secondary: "#1E3A5F"
    on-secondary: "#FFFFFF"
    secondary-container: "#D8E2EF"
    on-secondary-container: "#0B1B3B"
    surface: "#EEF2F7"
    surface-container: "#FFFFFF"
    surface-container-low: "#E5EBF3"
    surface-container-high: "#DCE4EF"
    on-surface: "#1F2937"
    on-surface-strong: "#0B1B3B"
    on-surface-variant: "#475569"
    outline: "#94A3B8"
    outline-variant: "#D8E2EF"
    sos: "#DC2626"
    on-sos: "#FFFFFF"
    sos-container: "#FEE2E2"
    on-sos-container: "#991B1B"
    safe: "#15803D"
    on-safe: "#FFFFFF"
    safe-container: "#DCFCE7"
    on-safe-container: "#14532D"
    warning: "#D97706"
    on-warning: "#2A2A2A"
    warning-container: "#FEF3C7"
    on-warning-container: "#78350F"
  dark:
    primary: "#93C5FD"
    on-primary: "#060C18"
    primary-container: "#1E3A5F"
    on-primary-container: "#F8FAFC"
    secondary: "#60A5FA"
    on-secondary: "#060C18"
    secondary-container: "#162A4A"
    on-secondary-container: "#E2E8F0"
    surface: "#060C18"
    surface-container: "#0F1C33"
    surface-container-low: "#0B1528"
    surface-container-high: "#162745"
    on-surface: "#F8FAFC"
    on-surface-strong: "#FFFFFF"
    on-surface-variant: "#94A3B8"
    outline: "#475569"
    outline-variant: "#1E3A5F"
    sos: "#DC2626"
    on-sos: "#FFFFFF"
    sos-container: "#450A0A"
    on-sos-container: "#FECACA"
    safe: "#16A34A"
    on-safe: "#052E16"
    safe-container: "#052E16"
    on-safe-container: "#86EFAC"
    warning: "#F59E0B"
    on-warning: "#070F1F"
    warning-container: "#451A03"
    on-warning-container: "#FDE68A"
```

## Typography

**Plus Jakarta Sans** provides crisp geometric clarity for headings, navigation, and body text, paired with **Geist Mono** using `tabular-nums` for countdown timers, GPS coordinates, seismic magnitudes, and battery percentages. Every text level meets WCAG AA+ contrast across both light and dark surfaces.

```yaml
typography:
  display-lg:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 40px
    fontWeight: 800
    lineHeight: 44px
    letterSpacing: -0.75px
  display-lg-mobile:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 32px
    fontWeight: 800
    lineHeight: 36px
    letterSpacing: -0.5px
  headline-lg:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 24px
    fontWeight: 700
    lineHeight: 30px
    letterSpacing: -0.3px
  headline-md:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 20px
    fontWeight: 700
    lineHeight: 26px
    letterSpacing: -0.2px
  title-md:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 16px
    fontWeight: 700
    lineHeight: 22px
    letterSpacing: 0px
  body-md:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.1px
  label-lg:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 14px
    fontWeight: 700
    lineHeight: 20px
    letterSpacing: 0.1px
  label-sm:
    fontFamily: "Plus Jakarta Sans"
    fontSize: 12px
    fontWeight: 700
    lineHeight: 14px
    letterSpacing: 0.4px
  mono-md:
    fontFamily: "Geist Mono"
    fontSize: 13px
    fontWeight: 600
    lineHeight: 18px
    letterSpacing: 0px
    fontFeature: "tnum"
  mono-lg:
    fontFamily: "Geist Mono"
    fontSize: 28px
    fontWeight: 700
    lineHeight: 32px
    letterSpacing: -0.5px
    fontFeature: "tnum"
```

## Layout & Spacing

Mobile-first fluid layout anchored to a **390×844** baseline, scaling cleanly across compact phones, large phones, and tablets. All interactive touch targets enforce a **48px (48dp) minimum height/hit area**. A strict 4px/8px spacing grid keeps cards, sensor toggles, and status bars aligned.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 12px
  gutter-lg: 16px
  gutter-xl: 24px
  section: 24px
  page-margin: 16px
```

## Elevation & Depth

Hierarchy relies on **tonal surface stepping** and **1px hairline slate borders** (`#D8E2EF` in light mode, `#1E3A5F` in dark mode) rather than heavy drop shadows. In dark mode, cards step upward from `#070F1F` to `#0F1C33` with crisp `#1E3A5F` outlines for effortless low-light scanning.

## Shapes

Generous, reassuring rounded corners (16px–24px on cards and sheets, 9999px pills for status badges and the circular SOS button) soften the clinical precision of emergency telemetry.

```yaml
rounded:
  sm: 8px
  DEFAULT: 12px
  md: 16px
  lg: 20px
  xl: 24px
  full: 9999px
```

## Motion & Micro-interaction

Motion is calm, deliberate, and hardware-accelerated (`transform` and `opacity` only). Interactive taps respond immediately within `100ms`, while emergency alerts and bottom sheets enter with a controlled deceleration curve. Concentric SOS ripple rings pulse steadily without distracting jitter.

```yaml
motion:
  state-change:
    duration: 120ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 240ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  sos-pulse:
    duration: 1800ms
    delay: 0ms
    timingFunction: cubic-bezier(0.4, 0, 0.2, 1)
```

## Voice & Content Strategy

- **Tone of Voice:** Calm, direct, and reassuring. Never alarmist in idle states; crisp and actionable during active alerts.
- **Capitalisation:** Title Case for screen headers and navigation tabs; Sentence case for descriptions, sensor states, and helper text.
- **Action Labels:** Clear verb-first actions (`Hold for SOS`, `I Am Safe — Cancel`, `Mark Myself Safe`, `Add Contact`).
- **Localization & Telemetry:** Realistic Pakistan-localized data (`+92 300 ...`, `Rescue 1122`, `Islamabad F-7/2`, `Lahore Gulberg III`, `33.7215° N, 73.0433° E`) with `tabular-nums` on all coordinates, countdowns, and battery metrics.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Toggle** → `@components/toggle.html` — `toggle-standard`, `toggle-label`, `toggle-description`
- **Typography** → `@components/typography.html` — `typography-display`, `typography-body`, `typography-label`
