KVM run 46207536394, desktop-pointer step 2, boot 1. These are exact P6
framebuffer crops of x=880..969 and y=55..129 from the original evidence,
without scaling or color changes. Original full-frame SHA-256 values:

- `baseline.ppm`: `4f2e2e8cab229d549be02884c2e874d91ffe82536a44309addbdc0a5f9eed950`
- `arrow.ppm`: `661c7b490babe5443a1363365799c4b2f82a7159ed555d02a9d358f4d85d5a5d`
- `busy.ppm`: `0c8a976234d2e9afe5b734fa1fb0cf8cb6bb39c5337061e032fa92b69a61ffce`

The runner requested a correction from arrow top-left `(941,89)` toward
`(925,100)`. The next capture contained a busy spinner at top-left `(919,86)`.
Those top-left pixels belong to different cursor shapes and cannot be used as
a physical motion pair. Full frames and interaction receipts remain in the
KVM evidence artifact.
