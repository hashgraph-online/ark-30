//! A disposable external Ed25519 signer. Only the child owns the secret.
//! Its parent supplies reviewed binary messages via private pipes. Real wallets
//! must authenticate the requester and independently display and authorize intent.
use anyhow::{Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zeroize::Zeroizing;

pub fn serve() -> Result<()> {
    let key = SigningKey::from_bytes(&Zeroizing::new(ark30_crypto::random_array()?));
    let mut out = io::stdout().lock();
    writeln!(out, "{}", hex::encode(key.verifying_key().to_bytes()))?;
    out.flush()?;
    for line in io::stdin().lock().lines() {
        let message = hex::decode(line?)?;
        writeln!(out, "{}", hex::encode(key.sign(&message).to_bytes()))?;
        out.flush()?;
    }
    Ok(())
}

pub struct Wallet {
    process: Child,
    writer: ChildStdin,
    reader: BufReader<ChildStdout>,
}
impl Wallet {
    pub fn start() -> Result<(Self, Vec<u8>)> {
        let mut process = Command::new(std::env::current_exe()?)
            .arg("--fixture-wallet")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let writer = process.stdin.take().expect("piped input");
        let reader = BufReader::new(process.stdout.take().expect("piped output"));
        let mut wallet = Self {
            process,
            writer,
            reader,
        };
        let public_key = wallet.receive()?;
        ensure!(public_key.len() == 32);
        Ok((wallet, public_key))
    }
    fn receive(&mut self) -> Result<Vec<u8>> {
        let mut line = String::new();
        ensure!(self.reader.read_line(&mut line)? > 0, "wallet stopped");
        Ok(hex::decode(line.trim())?)
    }
    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        writeln!(self.writer, "{}", hex::encode(message))?;
        self.writer.flush()?;
        self.receive()
    }
    pub fn finish(mut self) -> Result<()> {
        drop(self.writer);
        ensure!(self.process.wait()?.success());
        Ok(())
    }
}
