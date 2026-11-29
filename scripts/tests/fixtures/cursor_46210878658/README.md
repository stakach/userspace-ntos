KVM run 46210878658, desktop-pointer step 2, boot 1. These P6 files are
unscaled framebuffer crops of x=900..969, y=70..129. Original full-frame
SHA-256 values:

- `baseline.ppm`: `18460a4eb158fddc672eb41966f8ae6114deeaf9acf2b83100bc1552c5d599ac`
- `arrow.ppm` (aim 4): `b0d32e5f793760c09d221f3dfb03044e488b75a388d70c556c6982c64729b64e`
- `busy.ppm` (aim 7): `fb9935d84ce9fd47e901c0e665f7fe09cbcbcf765790c917d8d0072179814bf4`

The busy animation's 15x21 changed-pixel footprint is tall. Its blue pixels
lack the achromatic outline/fill that the pointer arrow carries, so footprint
dimensions alone cannot authorize a click.
