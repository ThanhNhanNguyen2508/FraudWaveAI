# Vendored third-party code

| Field | Value |
| --- | --- |
| Name | jsQR |
| Version | 1.4.0 |
| Source | https://registry.npmjs.org/jsqr/-/jsqr-1.4.0.tgz |
| npm integrity | sha512-dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A== |
| File | `jsQR-1.4.0.js` (the package's `dist/jsQR.js`), sha256 `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` |
| License | Apache-2.0 (`jsQR-1.4.0.LICENSE`) |
| Modified | No: copied byte for byte. A test pins the hash. |

Why it is here: the camera scanner uses it to detect that a QR code is in view when the browser has
no `BarcodeDetector`. It is served by this app at `/web/assets/jsQR-1.4.0.js` (no CDN) and loaded
only when needed. It only detects a QR; the recipient is still decoded and checked by the server
(`/web/api/qr`). To update it, audit the new release, copy it byte for byte and change the hash in
this file and in `tests/unit/test_web_static.py` together.
