//! Select complete public definitions from pinned, mixed-purpose source files.
//! A changed or non-unique boundary must break the build until reviewed.
use std::{env, fs, path::PathBuf};

pub fn read(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
        .replace("\r\n", "\n")
}

fn position(text: &str, marker: &str) -> usize {
    let mut matches = text.match_indices(marker);
    let (index, _) = matches
        .next()
        .unwrap_or_else(|| panic!("missing source boundary {marker:?}"));
    assert!(
        matches.next().is_none(),
        "ambiguous source boundary {marker:?}"
    );
    index
}

pub fn section<'a>(text: &'a str, first: &str, after: &str) -> &'a str {
    let start = position(text, first);
    let end = if after.is_empty() {
        text.len()
    } else {
        position(text, after)
    };
    &text[start..end]
}

pub fn emit(name: &str, parts: &[&str]) {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join(name), parts.join("\n")).unwrap();
}
