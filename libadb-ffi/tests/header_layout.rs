//! The options structures as `libadb.h` lays them out against the Rust
//! ones: a C compiler reads the header and checks every offset, so a
//! field that moved in one of the two fails here and not in a caller.

#![cfg(unix)]

use std::mem::offset_of;
use std::process::Command;

macro_rules! layout {
    ($options:ident { $($field:ident),+ }) => {
        [
            format!(
                "_Static_assert(sizeof({0}) == {1}, \"the size of {0}\");\n",
                stringify!($options),
                size_of::<adb::$options>(),
            ),
            $(format!(
                "_Static_assert(offsetof({0}, {1}) == {2}, \"{1} in {0}\");\n",
                stringify!($options),
                stringify!($field),
                offset_of!(adb::$options, $field),
            ),)+
        ]
        .concat()
    };
}

fn assert_compiles(checks: &str) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("layout.c");
    let text = format!("#include <stddef.h>\n#include \"libadb.h\"\n{checks}");
    std::fs::write(&source, &text).unwrap();

    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let output = Command::new(cc)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only"])
        .arg(concat!("-I", env!("CARGO_MANIFEST_DIR"), "/include"))
        .arg(&source)
        .output()
        .expect("a C compiler, which linking this test took too");
    assert!(
        output.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_connect_options_are_laid_out_as_the_header_says() {
    assert_compiles(&layout!(adb_connect_options_t {
        size,
        flags,
        timeout_ms
    }));
}

#[test]
fn the_connect_initializer_fills_every_field() {
    assert_compiles(
        "static const adb_connect_options_t options = ADB_CONNECT_OPTIONS_INIT;\n\
         const void *use(void) { return &options; }\n",
    );
}

#[cfg(feature = "pairing")]
#[test]
fn the_pair_options_are_laid_out_as_the_header_says() {
    assert_compiles(&layout!(adb_pair_options_t {
        size,
        flags,
        timeout_ms
    }));
}

#[cfg(feature = "pairing")]
#[test]
fn the_pair_initializer_fills_every_field() {
    assert_compiles(
        "static const adb_pair_options_t options = ADB_PAIR_OPTIONS_INIT;\n\
         const void *use(void) { return &options; }\n",
    );
}
