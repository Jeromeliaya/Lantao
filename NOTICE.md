# Project lineage and attribution

Lantao is maintained at <https://github.com/Jeromeliaya/Lantao>. Its first
application release is 0.0.1, continuing the Otter Proxy source tree rather than
replacing its history.

The imported source baseline is `5a0de239638e5458c27da674cdcd8945428c8448`
from <https://github.com/famintt/otter-proxy>. The selected maintenance repository
was initially <https://github.com/Jeromeliaya/otter-proxy>; its main through
`98250f894ecb54639f399000a13a01e06f679ec0` is preserved, including the deployment
and QUIC handshake fixes. The original commits and author records remain in Git.
The distribution repository <https://github.com/virgo699/otter> is a historical
reference, not the download source for Lantao releases.

Changing the project name and maintenance destination does not transfer or erase
copyright in earlier contributions. Existing author and license notices must be
retained. The root package continues to declare the upstream MIT license.

The vendored Quinn protocol implementation is a third-party component with its
own MIT and Apache-2.0 license files under `vendor/quinn-proto/`. Its upstream
notices and license terms are unchanged by the Lantao rename. Other dependencies
retain their respective licenses.

Wire v3 is retained for compatibility. In particular, `otter-hello-v3` and
`otter-mux-v3` are historical protocol domain bytes, not stale download sources
or application branding. Lantao emits `lantao://` node invitations and also
imports legacy `otter://` invitations.
