use crate::Error;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Argon2id v1.3 parameters, validated before any memory allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParameters {
    /// Memory in KiB: 32–128 MiB.
    pub memory_kib: u32,
    /// Iterations: 2–6.
    pub iterations: u32,
    /// Parallelism: 1–4 lanes.
    pub lanes: u32,
}
impl Default for KdfParameters {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            lanes: 1,
        }
    }
}
impl KdfParameters {
    /// Enforce local security floors and hostile-header work ceilings.
    pub fn validate(self) -> Result<(), Error> {
        if !(32 * 1024..=128 * 1024).contains(&self.memory_kib)
            || !(2..=6).contains(&self.iterations)
            || !(1..=4).contains(&self.lanes)
        {
            return Err(Error::KdfParameters);
        }
        Ok(())
    }
    pub(crate) fn derive(
        self,
        password: &[u8],
        salt: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.validate()?;
        if password.is_empty() || password.len() > 1024 {
            return Err(Error::Limit);
        }
        let params = Params::new(self.memory_kib, self.iterations, self.lanes, Some(32))
            .map_err(|_| Error::KdfParameters)?;
        let count = params.block_count();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        // The allocating convenience API does not wipe its memory matrix.
        let mut blocks = Zeroizing::new(vec![Block::new(); count]);
        let mut output = Zeroizing::new([0; 32]);
        argon
            .hash_password_into_with_memory(password, salt, output.as_mut(), blocks.as_mut_slice())
            .map_err(|_| Error::Crypto)?;
        Ok(output)
    }
    /// Measure this machine and select bounded iterations for a requested target.
    /// The target is advisory: hardware may be slower than the allowed floor.
    pub fn calibrate(
        password: &[u8],
        memory_kib: u32,
        target: Duration,
    ) -> Result<Calibration, Error> {
        if !(Duration::from_millis(100)..=Duration::from_secs(2)).contains(&target) {
            return Err(Error::KdfParameters);
        }
        let salt = ark30_crypto::random_array::<16>()?;
        let mut parameters = Self {
            memory_kib,
            iterations: 2,
            lanes: 1,
        };
        let started = Instant::now();
        drop(parameters.derive(password, &salt)?);
        let floor_elapsed = started.elapsed();
        let estimate = (target.as_nanos().saturating_mul(2) / floor_elapsed.as_nanos().max(1))
            .clamp(2, 6) as u32;
        parameters.iterations = estimate;
        let measured = Instant::now();
        drop(parameters.derive(password, &salt)?);
        let mut elapsed = measured.elapsed();
        // Recheck the measured choice: allocation/cache noise can make the
        // initial estimate optimistic. Iterations only increase, at most to six.
        while elapsed < target && parameters.iterations < 6 {
            let estimate = target
                .as_nanos()
                .saturating_mul(u128::from(parameters.iterations))
                .div_ceil(elapsed.as_nanos().max(1));
            parameters.iterations = estimate.clamp(u128::from(parameters.iterations + 1), 6) as u32;
            let measured = Instant::now();
            drop(parameters.derive(password, &salt)?);
            elapsed = measured.elapsed();
        }
        Ok(Calibration {
            parameters,
            elapsed,
            floor_elapsed,
            target_reached: elapsed >= target,
        })
    }
}

/// Actual calibration measurements, without password or derived key material.
#[derive(Clone, Copy, Debug)]
pub struct Calibration {
    /// Selected parameters within the hard bounds.
    pub parameters: KdfParameters,
    /// Measured time using the selected parameters.
    pub elapsed: Duration,
    /// Measured time at the minimum two iterations.
    pub floor_elapsed: Duration,
    /// Whether the measured selection met the advisory target before hitting
    /// the upper iteration bound. False is a truthful bounded saturation result.
    pub target_reached: bool,
}
