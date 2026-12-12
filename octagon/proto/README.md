# Octagon protobuf schemas

`octagon.proto` holds every protobuf message the crate encodes or decodes. The
Rust code in `src/proto.rs` is generated from it with pb-rs (quick-protobuf's
code generator, `cargo install pb-rs`) and checked in. Regenerate it from the
crate directory with:

    pb-rs -D -o src/proto.rs proto/octagon.proto

`-D` makes strings and byte fields owned (`String`, `Vec<u8>`) instead of
borrowed. Do not edit `src/proto.rs` by hand and do not run rustfmt on it (the
file carries `rustfmt_skip`).

Field numbers come from the reverse-engineered Apple sources named in the schema
comments. Declare fields in numeric order: the generated writer emits them in
declaration order and the Octagon peers sign the resulting bytes, so the wire
fixtures in `tests/fixtures/wire.txt` (captured from the earlier hand-written
encoder) must keep passing.
