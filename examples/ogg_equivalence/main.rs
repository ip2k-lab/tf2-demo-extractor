//! Compare Ogg/Opus extraction against WAV extraction of the same demos.
//!
//! `cargo run --release --features wav --example ogg_equivalence -- OGG_ROOT WAV_ROOT`
//!
//! Each root holds extractor outputs (directories with `manifest.json`),
//! matched by `source.sha256`; manifests must agree apart from the container.
//! Every `.opus` file is demuxed and checked by `ogg_opus::demux`, decoded by
//! libopus in both `ogg_decode` modes, and compared with the WAV twice: whole
//! file, and packet by packet at each packet's timeline position from the
//! manifest. Prints aggregate JSON only: no paths, identities, names or audio.
//!
//! The example has no `[[example]]` manifest entry, so Docker build contexts
//! that copy only `Cargo.toml` and `src/` still parse. Without the `wav`
//! feature it builds as a stub that exits with a usage error.
#[cfg(feature = "wav")]
mod compare;

#[cfg(feature = "wav")]
fn main() -> anyhow::Result<()> {
    compare::main()
}

#[cfg(not(feature = "wav"))]
fn main() {
    eprintln!(
        "ogg_equivalence needs the wav feature: cargo run --features wav --example ogg_equivalence"
    );
    std::process::exit(2);
}
