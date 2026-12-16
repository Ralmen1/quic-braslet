pub mod net;

use std::sync::OnceLock;

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

/// Idempotently install the ring CryptoProvider required by rustls 0.23+.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
pub(crate) fn ring_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}
