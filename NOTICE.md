# Project lineage and attribution

Lantao is maintained at <https://github.com/Jeromeliaya/Lantao>. Its current
stable release is v0.1.2, continuing the Otter Proxy source tree rather than
replacing its history. Releases before v0.1.0 are no longer published.

The imported source baseline is `5a0de239638e5458c27da674cdcd8945428c8448`
from <https://github.com/famintt/otter-proxy>. The selected maintenance repository
was initially <https://github.com/Jeromeliaya/otter-proxy>; its main through
`98250f894ecb54639f399000a13a01e06f679ec0` is preserved, including the deployment
and QUIC handshake fixes. The original commits and author records remain in Git.
The distribution repository <https://github.com/virgo699/otter> is a historical
reference, not the download source for Lantao releases.

Changing the project name and maintenance destination does not transfer or erase
copyright in earlier contributions. Existing author and license notices must be
retained.

## License

Starting after the v0.1.0 release, Lantao is distributed under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md). Commercial use requires a
separate license granted by the copyright holder; contact the maintainer via
<https://github.com/Jeromeliaya> or open an issue in this repository.

Releases up to and including v0.1.0 were published under the MIT license and
remain available under those terms; that grant cannot be revoked for copies
already received. Source inherited from the Otter Proxy upstream keeps its
original attribution and MIT terms as recorded in this notice and in Git
history. New Lantao code and modifications are licensed under the PolyForm
Noncommercial License 1.0.0.

The vendored Quinn protocol implementation is a third-party component with its
own MIT and Apache-2.0 license files under `vendor/quinn-proto/`. Its upstream
notices and license terms are unchanged by the Lantao rename. Other dependencies
retain their respective licenses.

Wire v3 is retained for compatibility. In particular, `otter-hello-v3` and
`otter-mux-v3` are historical protocol domain bytes, not stale download sources
or application branding. Lantao emits `lantao://` node invitations and also
imports legacy `otter://` invitations.
