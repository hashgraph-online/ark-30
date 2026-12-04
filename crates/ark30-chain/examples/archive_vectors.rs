//! Reproducible ARK vectors from PUBLIC NIST test keys, never custody secrets.
//! Deterministic SLH signing is fixture-only; the runtime provider is randomized.
#[path = "support/corpus.rs"]
mod corpus;
use std::{fs::OpenOptions, io::Write, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !(2..=3).contains(&args.len()) || !matches!(args[0].as_str(), "--write" | "--check") {
        return Err(
            "usage: archive_vectors (--write|--check) EXISTING_CORPUS_DIRECTORY [NIST_DIRECTORY]"
                .into(),
        );
    }
    let directory = Path::new(&args[1]);
    if !directory.is_dir() {
        return Err("corpus directory must already exist".into());
    }
    let nist = args.get(2).map_or(Path::new("vectors/nist"), Path::new);
    let ml = std::fs::read(nist.join("ml-keygen.json"))?;
    let slh = std::fs::read(nist.join("slh-keygen.json"))?;
    let (manifest, files) = corpus::generate(&ml, &slh)?;
    let mut outputs: Vec<(String, Vec<u8>)> = files
        .into_iter()
        .map(|(name, bytes)| (name, format!("{}\n", corpus::hex(&bytes)).into_bytes()))
        .collect();
    outputs.push((
        "manifest.json".into(),
        format!("{}\n", serde_json::to_string_pretty(&manifest)?).into_bytes(),
    ));
    for (name, bytes) in outputs {
        let target = directory.join(&name);
        if target.exists() {
            if std::fs::read(&target)? != bytes {
                return Err(format!("accepted corpus differs: {name}; refusing overwrite").into());
            }
        } else if args[0] == "--write" {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)?;
            output.write_all(&bytes)?;
            output.sync_all()?;
        } else {
            return Err(format!("missing accepted corpus file: {name}").into());
        }
        println!("{name}: exact reproducible public fixture passed");
    }
    Ok(())
}
