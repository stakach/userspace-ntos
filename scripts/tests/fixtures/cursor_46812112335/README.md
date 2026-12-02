Exact RGB crops from KVM run 46812112335, boot 1, Command Prompt result click.
The 70×50 crops cover original framebuffer x=80..149, y=245..294. They retain
the target-local arrow and hover-highlight transition without scaling or edits.
The full 1024×768 PPMs remain in the run artifact; their SHA-256 values are:

- `neutral`: `b1a13d9de1eab16cb46f5344e0185862931b2dded4a8cc9efe04d56a0c6f8650`
- `aim-1`: `f37b9a0b8e1ed256e9622be6b26bc7db60b27d1dff6e4ccc4875105a688458f1`
- `aim-34`: `2a9f4265f44abc07f6f0d9e2eb0122049261e9cd71061f08034101f07b7fffac`

Aim 1 measured an 11×20 arrow at original (100,261). The later frame visibly
retains that arrow on the repainted highlighted result row, but the ordinary
neutral-to-aim geometry gate refuses the broad repaint.
