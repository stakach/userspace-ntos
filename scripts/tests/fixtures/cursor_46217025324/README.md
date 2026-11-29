Exact framebuffer evidence from KVM run 46217025324, boot 1, desktop-pointer step.
The `.ppm.gz` files are gzip-compressed copies of the original 1024×768 PPMs;
decompression restores the original bytes. SHA-256 of each uncompressed PPM:

- `neutral.ppm`: `d6481e90d3f4626915b58270c18547f5c9516408f450be417fe91b50b2c09690`
- `aim-1.ppm`: `fcfa8246f978c47b7054a25c2976175737430c869e2d29c8319e3eb7a169534e`
- `aim-36.ppm`: `b2fec4dec875292dec4f61cb35d6c98f3970c483dbe1b9d35026a76341ab9558`

The runner pinned the pointer at (0,767) and requested (925,100). The guest
arrow measured (195,626), with an 11×21 footprint, outside the target-local
128-pixel search. Original run logs and uncompressed frames are retained under
`/tmp/native-kvm-smoke-46217025324/` on the validation host.
