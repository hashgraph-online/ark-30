//! Real PQ and official DeRec protocol; delivery/ledger remain simulated.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let reports = runtime.block_on(async {
        tokio::task::spawn_blocking(move || {
            let handle = tokio::runtime::Handle::current();
            [
                ark30_core::v2::Profile::Standard,
                ark30_core::v2::Profile::Protected,
                ark30_core::v2::Profile::Root,
            ]
            .into_iter()
            .map(|profile| handle.block_on(ark30_derec::run(profile)))
            .collect::<Result<Vec<_>, _>>()
        })
        .await
    })??;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"schema":"ark30.working-group-v2/v1","reports":reports,"real_network":false,"release_ready":false,"zkbc":"informational"})
        )?
    );
    Ok(())
}
