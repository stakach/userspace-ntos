KVM 47175175535, interaction step 3 (`start-menu`). These are lossless
PPM crops at x=0..159 and y=610..767 from the saved 1024x768 frames in
evidence artifact 15762770338. The cursor is measured at (64,710) in
`aim-20`, short of the Start target (28,743); the changed desktop makes the
same cursor unmeasurable against the old neutral frame in `aim-21`.

Full-frame SHA-256:

- neutral: `c9acd714c8fbd30ae11aaf7f331bd89f04fb8ea40d849ee08a9fd84e74d92a22`
- aim-20: `29ce6558b8781d8e05392fac4766310a698dec07422351f19111832a2cb9a60f`
- aim-21: `8b42d7295c89d7fc426d9dd44fa6f21f84caa963ed98d43223c3eca1cf52a1ee`

The test verifies the uncompressed crop SHA-256 before measuring. The full
frames and interaction log remain in the KVM artifact.
