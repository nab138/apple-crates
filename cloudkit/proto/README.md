# CloudKit protobuf schema

`cloudkit.proto` holds the CloudKit (CKDP) messages the crate encodes and
decodes. The Rust code in `src/proto.rs` is generated from it with
pb-rs (quick-protobuf's code generator, `cargo install pb-rs`) and checked in.
Regenerate it from the crate directory with:

    pb-rs -D -o src/proto.rs proto/cloudkit.proto

`-D` makes strings and byte fields owned instead of borrowed. Do not edit
`src/proto.rs` by hand and do not run rustfmt on it (the file carries
`rustfmt_skip`).

Declare fields in numeric order: the generated writer emits them in declaration
order, and `tests/cloudkit_wire.rs` compares the requests with bytes captured
from the earlier hand-written encoder (`tests/fixtures/cloudkit_wire.txt`).
