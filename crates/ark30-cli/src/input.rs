use crate::Error;
use ark30_client::PreparedInspection;
use std::io::{IsTerminal, Read, Write};
use zeroize::Zeroizing;
/// Deliberate interaction boundary; tests supply generated passwords/decisions.
pub trait Interaction: Send {
    /// Take one bounded owned password; caller specifies source/backup purpose.
    fn password(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, Error>;
    /// Present COMPLETE semantic inspection, then obtain an explicit decision.
    fn approve(&mut self, inspection: &PreparedInspection) -> Result<bool, Error>;
    /// Present the complete native setup view, including renewal authority,
    /// and obtain an explicit decision. Unknown integrations default to denial.
    fn approve_native_setup(&mut self, _inspection: &serde_json::Value) -> Result<bool, Error> {
        Ok(false)
    }
}
/// Actual hidden terminal passwords or explicitly requested bounded stdin lines.
pub struct TerminalInteraction {
    password_stdin: bool,
}
impl TerminalInteraction {
    /// Select explicit stdin password mode; there is no environment/argv fallback.
    pub fn new(password_stdin: bool) -> Self {
        Self { password_stdin }
    }
}
impl Interaction for TerminalInteraction {
    fn approve_native_setup(&mut self, inspection: &serde_json::Value) -> Result<bool, Error> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(Error::ApprovalDenied);
        }
        let mut stderr = std::io::stderr().lock();
        writeln!(
            stderr,
            "Hedera native topic setup\n{}\nConfirm creation and renewal authority [y/N]:",
            serde_json::to_string_pretty(inspection).map_err(|_| Error::Worker)?
        )
        .map_err(|_| Error::Filesystem)?;
        stderr.flush().map_err(|_| Error::Filesystem)?;
        let answer = read_line_bounded(&mut std::io::stdin().lock(), 8, false)?;
        Ok(matches!(answer.as_slice(), b"y" | b"Y" | b"yes"))
    }
    fn password(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let value = if self.password_stdin {
            read_line_bounded(&mut std::io::stdin().lock(), 1024, true)?
        } else {
            let password = rpassword::prompt_password(prompt).map_err(|_| Error::Prerequisite)?;
            Zeroizing::new(password.into_bytes())
        };
        if value.is_empty() || value.len() > 1024 {
            return Err(Error::Limit);
        }
        Ok(value)
    }
    fn approve(&mut self, inspection: &PreparedInspection) -> Result<bool, Error> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(Error::ApprovalDenied);
        }
        let mut stderr = std::io::stderr().lock();
        writeln!(
            stderr,
            "ARK-30 authorization\n{}\nConfirm [y/N]:",
            serde_json::to_string_pretty(&crate::output::inspection(inspection))
                .map_err(|_| Error::Worker)?
        )
        .map_err(|_| Error::Filesystem)?;
        stderr.flush().map_err(|_| Error::Filesystem)?;
        let answer = read_line_bounded(&mut std::io::stdin().lock(), 8, false)?;
        Ok(matches!(answer.as_slice(), b"y" | b"Y" | b"yes"))
    }
}
pub(crate) fn read_line_bounded(
    reader: &mut dyn Read,
    limit: usize,
    secret: bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
    loop {
        let mut byte = zeroize::Zeroizing::new([0u8; 1]);
        let count = reader.read(&mut *byte).map_err(|_| Error::Filesystem)?;
        if count == 0 {
            if secret {
                return Err(Error::InvalidInput);
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() == limit {
            return Err(Error::Limit);
        }
        bytes.push(byte[0]);
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stdin_secret_framing_is_bounded_and_requires_line_termination() {
        assert_eq!(
            &*read_line_bounded(&mut &b"fixture\nnext\n"[..], 7, true).unwrap(),
            b"fixture"
        );
        assert_eq!(
            &*read_line_bounded(&mut &b"fixture\r\n"[..], 8, true).unwrap(),
            b"fixture"
        );
        assert!(matches!(
            read_line_bounded(&mut &b"missing-newline"[..], 32, true),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            read_line_bounded(&mut &b"too-long\n"[..], 3, true),
            Err(Error::Limit)
        ));
    }
}
