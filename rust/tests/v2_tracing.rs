#![cfg(feature = "tracing-redact")]
//! RedactMakeWriter plugged into tracing_subscriber::fmt.

use linearjeph_lof::redact::RedactMakeWriter;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn tracing_output_is_redacted() {
    let buf = Buf::default();
    let sink = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(RedactMakeWriter(move || sink.clone()))
        .finish();
    tracing::subscriber::with_default(sub, || {
        tracing::info!(
            bvn = "22212345678",
            "customer ada@example.ng called with key ljk_secretvalue123"
        );
    });
    let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(out.contains("customer"), "{out}");
    assert!(
        !out.contains("22212345678")
            && !out.contains("ada@example.ng")
            && !out.contains("secretvalue"),
        "{out}"
    );
    assert!(
        out.contains("[id11]") && out.contains("[email]") && out.contains("ljk_[redacted]"),
        "{out}"
    );
}
