//! Optional Linux rustls 0.23 ring adapter. Install before constructing QUIC configs.
use rustls::{
    CipherSuiteCommon, Error, SupportedCipherSuite, Tls13CipherSuite,
    crypto::{
        CryptoProvider,
        cipher::{AeadKey, Iv},
    },
    quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag},
};
use std::sync::OnceLock;

type Emit = unsafe extern "C" fn(u8, *const u8, usize, *const u8, usize);
struct Observer(&'static dyn Algorithm, Emit);
struct Packet(Box<dyn PacketKey>, Emit);

pub fn observe_aes128(provider: &mut CryptoProvider) {
    static SUITE: OnceLock<&'static Tls13CipherSuite> = OnceLock::new();
    let emit = {
        unsafe extern "C" {
            fn dlsym(
                handle: *mut std::ffi::c_void,
                name: *const std::ffi::c_char,
            ) -> *mut std::ffi::c_void;
        }
        // The preloaded sensor remains resident for the process lifetime.
        let ptr = unsafe { dlsym(std::ptr::null_mut(), c"rust_agent_quic_v1".as_ptr()) };
        if ptr.is_null() {
            return;
        }
        unsafe { std::mem::transmute::<*mut std::ffi::c_void, Emit>(ptr) }
    };
    let original = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap();
    for suite in &mut provider.cipher_suites {
        if !suite.tls13().is_some_and(|s| std::ptr::eq(s, original)) {
            continue;
        }
        *suite = SupportedCipherSuite::Tls13(SUITE.get_or_init(|| {
            Box::leak(Box::new(Tls13CipherSuite {
                common: CipherSuiteCommon {
                    suite: original.common.suite,
                    hash_provider: original.common.hash_provider,
                    confidentiality_limit: original.common.confidentiality_limit,
                },
                hkdf_provider: original.hkdf_provider,
                aead_alg: original.aead_alg,
                quic: Some(Box::leak(Box::new(Observer(original.quic.unwrap(), emit)))),
            }))
        }));
    }
}

impl Algorithm for Observer {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        Box::new(Packet(self.0.packet_key(key, iv), self.1))
    }
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        self.0.header_protection_key(key)
    }
    fn aead_key_len(&self) -> usize {
        self.0.aead_key_len()
    }
    fn fips(&self) -> bool {
        self.0.fips()
    }
}

impl Packet {
    fn observe(&self, dir: u8, header: &[u8], data: &[u8]) {
        // Synchronous borrowed slices. The sensor retains neither pointer.
        unsafe {
            (self.1)(
                dir,
                header.as_ptr(),
                header.len(),
                data.as_ptr(),
                data.len(),
            )
        }
    }
}

impl PacketKey for Packet {
    fn encrypt_in_place(&self, n: u64, h: &[u8], p: &mut [u8]) -> Result<Tag, Error> {
        self.observe(b'W', h, p);
        self.0.encrypt_in_place(n, h, p)
    }
    fn decrypt_in_place<'a>(&self, n: u64, h: &[u8], p: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let data = self.0.decrypt_in_place(n, h, p)?;
        self.observe(b'R', h, data);
        Ok(data)
    }
    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }
    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

#[test]
fn short_response_requires_valid_tag() {
    use rustls::{
        Side,
        quic::{Keys, Version},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    static READS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn count(dir: u8, _: *const u8, _: usize, _: *const u8, len: usize) {
        if dir == b'R' && len == 5 {
            READS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap();
    let keys = Keys::initial(
        Version::V1,
        suite,
        suite.quic.unwrap(),
        b"test-cid",
        Side::Client,
    );
    let packet = Packet(keys.local.packet, count);
    let mut data = vec![1, 3, 0, 0, 0xd9];
    let h = [0x40, 1, 0];
    let tag = packet.encrypt_in_place(0, &h, &mut data).unwrap();
    data.extend_from_slice(tag.as_ref());
    let mut invalid = data.clone();
    invalid[0] ^= 1;
    assert!(packet.decrypt_in_place(0, &h, &mut invalid).is_err());
    assert!(packet.decrypt_in_place(0, &h, &mut [0; 3]).is_err());
    assert_eq!(READS.load(Ordering::Relaxed), 0);
    assert_eq!(
        packet.decrypt_in_place(0, &h, &mut data).unwrap(),
        &[1, 3, 0, 0, 0xd9]
    );
    assert_eq!(READS.load(Ordering::Relaxed), 1);
}
