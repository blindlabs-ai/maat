# Maat-IR Native Cockpit Example

Compiles one declarative `Maat-IR` specification (`blindvpn_cockpit.ir.json`) into two zero-drift backends over a locked `64 B` little-endian `StateAtom64` + `16 B` `ActionSlot16` binary ABI:

- **`web/`:** Strict-CSP (`default-src 'none'`) Safe-DOM cockpit (`index.html`, `app.js`, `app.css`) decoding `StateAtom64` via `DataView` with `0` `MAAT-01..18` findings and `0` `Maat.lintLayout` findings.
- **`native/`:** Single-pass analytic obsidian SDF shaders (`cockpit_sdf.glsl <= 2.5 KB`, `cockpit_sdf.wgsl <= 2.5 KB`), C11 `state_atom.h` (`21` `_Static_assert` offset/size checks), and synchronized Android TalkBack `CockpitAccessibilityHelper.kt` (`ExploreByTouchHelper`).

## Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 maat_native_gen.py \
  --ir examples/native-cockpit/blindvpn_cockpit.ir.json \
  --out /tmp/maat-cockpit \
  --json
```
