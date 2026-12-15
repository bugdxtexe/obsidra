# Third-party source

The IPv4 TCP/UDP userspace networking stack under vendor/ is derived from HTTP Toolkit for Android: https://github.com/httptoolkit/httptoolkit-android

Pinned upstream commit: 53d7e356b1872d9ad20716113fc01b9388bdf4c3

HTTP Toolkit is AGPL-3.0 licensed; original AT&T Apache-2.0 copyright/license notices are retained in the files. This independent Android companion and its modifications are distributed under AGPL-3.0; LICENSE contains the license. The Go/Web application communicates with it over a local protocol.

Modifications: removed compile-only nullability annotations, replaced debug logging with a local no-op logger, and added task-authenticated local relay routing / selected-app capture. No Sentry, analytics, upstream UI, vendor remote service or automatic certificate modification is included.
