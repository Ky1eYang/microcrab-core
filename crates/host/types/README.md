# microcrab-host-types

Pure `no_std + alloc` wire DTOs, handle identifiers, portable path validation helpers, and capability constants shared between MicroCrab Host contracts and embedded/bare-metal Host protocol implementations.

OS/async traits (`FsApi`, `NetApi`, `ProcessApi`, `ShellApi`, `Host`), `std::io::Error` conversions, and Tokio cancellation primitives remain in `microcrab-host-api` behind its default `std` feature.
