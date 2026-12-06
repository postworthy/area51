# Midnight Phosphor alien

The four embedded sprites come from `cells.json` in the supplied
`midnight_phosphor_terminal_art.zip`. The `.rgb6` files contain cells
in row-major order. Each cell is six bytes: foreground RGB followed
by background RGB. The foreground is the upper half of the cell.

Dimensions are 20×12, 32×20, 48×30, and 64×40. The Director HUD draws
these pixels through Ratatui and never emits the archives' ANSI files
directly.

The `teleport-*.rgb6` files are from `cells.json` in
`teleport_midnight_phosphor_terminal_art_v2.zip`. They each contain 12
consecutive frames in the same format at 120 ms per frame. The 32×20
and 48×30 idle sizes use matching artwork. The 20×12 and 64×40 sizes
resample the nearest supplied variant without changing the sprite's
footprint during playback.

The `logo-*.rgb6` files come from `cells.json` in
`area51_logo_terminal_package.zip`. They contain 36 consecutive frames
at source sizes 40×9, 56×13, 72×16, and 96×22. Frame 0 is the supplied
idle artwork. AREA51 uses the manifest's frame durations and holds
the last frame after a click. The welcome screen chooses between the
wordmark and alien when the full 96×22 wordmark fits. Smaller
viewports always use the largest alien size that fits.
