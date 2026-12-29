# QR reader

The unmodified jsQR 1.4.0 distribution in this directory is from the npm package [jsqr](https://www.npmjs.com/package/jsqr/v/1.4.0), under the included Apache 2.0 license. The npm tarball SHA-512 is `dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A==`. The build pins the script digest and includes the license in the isolated QR worker. No CDN, analytics, remote QR API or runtime code installation is used.

## Encrypted phone copy

The disposable worker uses [kdbxweb 2.1.1](https://github.com/keeweb/kdbxweb), [@xmldom/xmldom 0.9.12](https://github.com/xmldom/xmldom) and [fflate 0.8.4](https://github.com/101arrowz/fflate). Their MIT notices are in [device-LICENSE.txt](device-LICENSE.txt) and the built worker. The build rejects a different SHA-256 for [device-lib.js](device-lib.js). No third-party script loads at runtime. A separate single-use worker receives only one selected record and the new file password, after the original worker verifies the owner. It never reads a user-provided database or XML file.

To reproduce this vendored file, copy [build-device.mjs](../../scripts/build-device.mjs) to a new empty directory outside the project. Run these commands there using npm and Node 24. Verify the source digest before extracting it.

```sh
npm init -y
npm pack --ignore-scripts kdbxweb@2.1.1
test "$(openssl dgst -sha512 -binary kdbxweb-2.1.1.tgz | openssl base64 -A)" = 'z+a2+BEzyK2kUh0xDekY7gwc9CkbzSetUyvc78NKVawxV06UG1KYbg9W9hZCJdQPYizIVePTvQsYUXIO1qtAhQ==' || exit 1
tar -xzf kdbxweb-2.1.1.tgz
npm install --ignore-scripts --save-exact esbuild@0.28.2 @xmldom/xmldom@0.9.12 fflate@0.8.4
printf 'module.exports = globalThis.crypto;\n' > web-only.js
node build-device.mjs
sha256sum device-lib.js device-LICENSE.txt
```

Expected SHA-256 values

- device-lib.js — 34b0f74bf84853cc958518e8d69a731983d1091ee6394c385bcdf5536817a4ec
- device-LICENSE.txt — eef954d6879fd0a4fc72ffd7cc7945bcdd19f454f1df6b07f9fa88afbbea8409
