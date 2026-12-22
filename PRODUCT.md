# Product

## Register

product

## Users

SOC analysts. They keep HydraSentinel open for hours, often on a second or wall
screen, and glance at it between other work. Their jobs on any screen:

1. **Notice**: has something new happened that needs a person? (an open alert,
   a new source, a session doing more than reconnaissance)
2. **Triage**: what did this attacker actually do, in order, and how bad is it?
3. **Act or hand off**: acknowledge or close the alert, export indicators,
   confirm the SOAR response fired.

They are fluent in security tooling (SIEMs, EDR consoles, ATT&CK) and impatient
with anything that slows those three steps.

## Product Purpose

HydraSentinel is the console for HydraPoT, an SSH honeypot whose fake machine is
answered by Cowrie, an on-device model or a cloud model. The dashboard turns
what attackers typed into decisions: what happened, who did it, what it maps to
in ATT&CK, which indicators to block, and whether the automated response ran.

Success: an analyst can tell in five seconds whether anything needs them, and
reach the full story of any session in two clicks.

## Brand Personality

**Calm, precise, in control.** Quiet by default, loud only when something needs
a person. The HydraPoT identity (black ink, amber, the pixel squid) is kept
and used with restraint: amber marks what matters, the squid marks the AI
analyst, nothing is decorative.

## Anti-references

- **Generic SaaS template**: gradient hero numbers, identical card grids, a
  dashboard that could be for any product.
- **Cluttered enterprise SIEM**: walls of equal-weight widgets and tiny tables
  with no clear priority (classic Splunk / QRadar home screens).
- **Too cute / toy-like**: the playful brand must never make a security team
  doubt the data.

## Design Principles

1. **Signal first.** Every screen leads with what needs a person now; context
   and history come after. Equal visual weight for everything is a failure.
2. **Live, never stale.** Data arrives as it happens and says how fresh it is.
   An analyst should never wonder whether they need to refresh.
3. **Every number opens its evidence.** A count, a chart bar or a row leads to
   the sessions and commands behind it.
4. **Show, then judge.** Facts (what was typed, what it maps to) are shown
   before verdicts (severity, risk), and verdicts say which rule produced them.
5. **One vocabulary.** The same colours mean the same thing everywhere: tactic
   colours, severity colours, agent colours.

## Accessibility & Inclusion

WCAG 2.2 AA: 4.5:1 text contrast, visible keyboard focus, full keyboard use.
Severity and status never rely on colour alone (always a word or icon too).
All motion respects `prefers-reduced-motion`. Assumed defaults, not yet
confirmed with users.
