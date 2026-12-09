# Third-party notices for Ocra 1.0.67 for Windows

Ocra includes Qt Base under the GNU Lesser General Public License version 3 and OpenPGP.js under the GNU Lesser General Public License version 3 or later. The libraries retain their own copyrights and licenses. The Ocra MIT license covers Ocra's own code.

## Corresponding source

The source archives are available at no extra charge alongside the Windows setup on the [Ocra 1.0.67 release](https://github.com/Balanciano/Ocra-Desktop/releases/tag/v1.0.67).

| Component | Release asset | Provenance |
| --- | --- | --- |
| Qt Base 6.11.1 | `qtbase-everywhere-src-6.11.1.tar.xz` | [Qt upstream source and checksum](https://download.qt.io/archive/qt/6.11/6.11.1/submodules/qtbase-everywhere-src-6.11.1.tar.xz.mirrorlist) |
| Qt Base Windows build recipes and patches | `ocra-1.0.67-qtbase-vcpkg-build-inputs.tar.gz` | [Pinned vcpkg baseline](https://github.com/microsoft/vcpkg/tree/e99d87dcf02926bfd629560e11e156329d5720c1), including the Qt Base port at tree `d5dcf61ca1fc4fb94a69b3b7fadff76587ecd0d5` |
| OpenPGP.js 6.3.1 | `openpgpjs-6.3.1-source.tar.gz` | [Upstream source commit](https://github.com/openpgpjs/openpgpjs/tree/2ac0048404b74a3595d503125b53f3b3d0486bec), also recorded by npm for this version |

### Qt Base rebuild and replacement

Use the vcpkg recipes from the release with Ocra's [tagged Windows build script](https://github.com/Balanciano/Ocra-Desktop/blob/v1.0.67/scripts/build_windows.ps1), [backend dependency manifest](https://github.com/Balanciano/Ocra-Desktop/blob/v1.0.67/backend/vcpkg.json), and [Windows release triplet](https://github.com/Balanciano/Ocra-Desktop/blob/v1.0.67/triplets/x64-windows-release.cmake). The port builds Qt Base 6.11.1 revision 1 with the `doubleconversion` and `network` features and applies the patches listed in `vcpkg/ports/qtbase/portfile.cmake`. The triplet uses dynamic linking, release mode, and the Windows x64 ABI. The port can download the upstream archive or use a copy in its vcpkg downloads directory.

Exit Ocra and back up your installed files. In the installation folder, replace the bundled `Qt6Core.dll`, `Qt6Network.dll`, and `Qt6Xml.dll` in `resources/backend` with the matching DLLs from the same interface-compatible Qt build. Start Ocra normally. Restore the original files if you need to switch back.

Qt copyright and license texts are installed at `resources/backend/licenses/qtbase.txt`. The Qt source archive also includes the GPLv3 and LGPLv3 texts and its third-party license information.

### OpenPGP.js rebuild and replacement

Extract the OpenPGP.js source archive. In a shell that supports its upstream build scripts, such as Git Bash on Windows, run `npm ci` in the extracted source to install dependencies and trigger its prepare script. `npm run build` rebuilds the JavaScript bundles after a source change.

Exit Ocra and back up `resources/app/node_modules/openpgp` in the installation folder. Copy the rebuilt `dist` output into that package directory. Keep its `package.json` and license and retain the package's entry points, including the `dist/node/openpgp.mjs` ESM entry used by Ocra. Start Ocra normally. The upstream source and installed package include the OpenPGP.js license.

Ocra includes the regular monochrome Noto Emoji font by Google LLC under the SIL Open Font License 1.1. The bundled font comes from [Fontsource Noto Emoji](https://fontsource.org/fonts/noto-emoji/about), version 5.3.3. The full license is in `resources/app/dist-ui/fonts/NotoEmoji-LICENSE.txt`.

Other included components retain their own notices. See `LICENSE` and `LICENSES.chromium.html` in the installation folder, `resources/backend/licenses` for native dependencies, and the license files under `resources/app/node_modules` and `resources/app/dist-ui/fonts`.
