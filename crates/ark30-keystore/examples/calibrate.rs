//! Measure bounded Argon2id using a public diagnostic fixture, never a real password.
use ark30_keystore::KdfParameters;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let result = KdfParameters::calibrate(
        b"public calibration fixture only",
        64 * 1024,
        Duration::from_millis(250),
    )?;
    println!(
        "{{\"algorithm\":\"Argon2id-v1.3\",\"memory_kib\":{},\"iterations\":{},\"lanes\":{},\"target_ms\":250,\"floor_us\":{},\"selected_us\":{},\"target_reached\":{},\"platform\":\"{}-{}\",\"fixture_password\":true,\"b0\":false}}",
        result.parameters.memory_kib,
        result.parameters.iterations,
        result.parameters.lanes,
        result.floor_elapsed.as_micros(),
        result.elapsed.as_micros(),
        result.target_reached,
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    Ok(())
}
