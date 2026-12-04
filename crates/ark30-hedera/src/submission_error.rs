use crate::Error;

/// Keep bounded public codes, never SDK error messages. Even a duplicate or
/// rejected precheck cannot establish the outcome of an earlier same-ID send.
pub(crate) fn classify(mut error: hiero_sdk::Error) -> Error {
    for _ in 0..8 {
        match error {
            hiero_sdk::Error::TimedOut(inner) => error = *inner,
            hiero_sdk::Error::TransactionPreCheckStatus { status, .. } => {
                return Error::SubmissionPrecheck(status as i32);
            }
            hiero_sdk::Error::GrpcStatus(status) => {
                return Error::SubmissionTransport(status.code() as u8);
            }
            _ => return Error::SubmissionUncertain,
        }
    }
    Error::SubmissionUncertain
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_busy_and_secret_payloads_remain_uncertain_and_redacted() {
        for status in [
            hiero_sdk::Status::DuplicateTransaction,
            hiero_sdk::Status::Busy,
        ] {
            let source = hiero_sdk::Error::TransactionPreCheckStatus {
                status,
                transaction_id: Box::new("0.0.2@1700000000.000000001".parse().unwrap()),
                cost: None,
            };
            let error = classify(hiero_sdk::Error::TimedOut(Box::new(source)));
            assert_eq!(error, Error::SubmissionPrecheck(status as i32));
            assert_eq!(
                crate::adapter::chain_error(error),
                ark30_chain::Error::SubmissionUncertain
            );
            assert!(error.to_string().contains("reconcile required"));
            assert!(!error.to_string().contains("1700000000"));
        }
        let source =
            hiero_sdk::Error::BasicParse(Box::new(std::io::Error::other("SECRET-DO-NOT-LOG")));
        let error = classify(source);
        assert_eq!(error, Error::SubmissionUncertain);
        assert!(!format!("{error:?} {error}").contains("SECRET"));
        assert_eq!(
            crate::adapter::chain_error(Error::SubmissionTransport(14)),
            ark30_chain::Error::SubmissionUncertain
        );
    }
}
