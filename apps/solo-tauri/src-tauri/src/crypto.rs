//! Device-side wire cryptography for the Codync Direct Channel (`docs/reference/remote-relay.md` §6).
//!
//! Verified byte-for-byte against `docs/reference/fixtures/remote-relay-vectors.json`.

use anyhow::{Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x_wing::{Decapsulate as _, KeyExport as _};
use zeroize::Zeroize;

/// Wire handshake version (§6.2): 2 is X-Wing (ML-KEM-768 + X25519).
pub const HANDSHAKE_VERSION: u8 = 2;
/// X-Wing public (encapsulation) key size in bytes.
pub const KEM_PUB: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing ciphertext size in bytes.
pub const KEM_CT: usize = x_wing::CIPHERTEXT_SIZE;

/// Maximum plaintext chunk size per encrypted frame (§6.3).
pub const CHUNK_SIZE: usize = 256 * 1024;
/// Maximum reassembled inner JSON message size (16 MiB).
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
/// Counter ceiling before rekey is required (§3.5).
pub const REKEY_AT: u64 = 1 << 32;

const FLAG_FINAL: u8 = 0x00;
const FLAG_MORE: u8 = 0x01;

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64url(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| anyhow!("invalid base64url"))
}

pub fn unb64url_n<const N: usize>(s: &str) -> Result<[u8; N]> {
    let bytes = unb64url(s)?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected {N} bytes in base64url field"))
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| anyhow!("OS RNG unavailable: {e}"))?;
    Ok(out)
}

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `SHA-256(hostSignPub)[0..16]`: raw 16-byte computer identifier.
pub fn computer_id_raw(host_sign_pub: &[u8; 32]) -> [u8; 16] {
    let digest = sha256_parts(&[host_sign_pub]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub fn computer_id(host_sign_pub: &[u8; 32]) -> String {
    b64url(&computer_id_raw(host_sign_pub))
}

/// Device Ed25519 identity keypair for `Caller::Device`.
#[derive(Clone)]
pub struct DeviceKey {
    signing: SigningKey,
    pub_bytes: [u8; 32],
}

impl DeviceKey {
    pub fn generate() -> Result<Self> {
        let mut seed = random_bytes::<32>()?;
        let key = Self::from_seed(seed);
        seed.zeroize();
        Ok(key)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();
        Self { signing, pub_bytes }
    }

    pub fn seed_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn public_bytes(&self) -> &[u8; 32] {
        &self.pub_bytes
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

pub fn verify_ed25519(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| anyhow!("bad Ed25519 public key"))?;
    key.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| anyhow!("signature verification failed"))
}

/// Ephemeral X-Wing (ML-KEM-768 + X25519) decapsulation key, backed by a 32-byte seed.
pub struct KemSecret(x_wing::DecapsulationKey);

impl KemSecret {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(x_wing::DecapsulationKey::from(seed))
    }

    pub fn generate() -> Result<Self> {
        let mut seed = random_bytes::<32>()?;
        let out = Self::from_seed(seed);
        seed.zeroize();
        Ok(out)
    }

    #[cfg(test)]
    pub fn seed(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn public(&self) -> Vec<u8> {
        x_wing::Decapsulator::encapsulation_key(&self.0)
            .to_bytes()
            .to_vec()
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ct = x_wing::Ciphertext::try_from(ct)
            .map_err(|_| anyhow!("expected a {KEM_CT}-byte X-Wing ciphertext"))?;
        Ok(self.0.decapsulate(&ct).into())
    }
}

/// Encapsulates to an X-Wing public key using OS randomness.
pub fn kem_encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let mut randomness = random_bytes::<64>()?;
    let res = kem_encapsulate_with(public, &randomness);
    randomness.zeroize();
    res
}

/// Encapsulates to an X-Wing public key with deterministic 64-byte randomness (test vectors).
pub fn kem_encapsulate_with(public: &[u8], randomness: &[u8; 64]) -> Result<(Vec<u8>, [u8; 32])> {
    let key = x_wing::EncapsulationKey::try_from(public)
        .map_err(|_| anyhow!("expected a {KEM_PUB}-byte X-Wing key"))?;
    let (ct, ss) = key.encapsulate_deterministic(&(*randomness).into());
    Ok((ct.to_vec(), ss.into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloWire {
    pub t: String,
    pub v: u8,
    pub dk: String,
    pub ek: String,
    pub n: String,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelKeys {
    pub d2h: [u8; 32],
    pub h2d: [u8; 32],
}

impl Drop for ChannelKeys {
    fn drop(&mut self) {
        self.d2h.zeroize();
        self.h2d.zeroize();
    }
}

/// Device-side §6.2 X-Wing v2 handshake state.
pub struct DeviceHello {
    pub wire: HelloWire,
    cid_raw: [u8; 16],
    host_sign_pub: [u8; 32],
    device_pub: [u8; 32],
    eph_secret: KemSecret,
    eph_pub: Vec<u8>,
    nonce: [u8; 32],
}

impl DeviceHello {
    pub fn new(device: &DeviceKey, host_sign_pub: [u8; 32], pair: bool) -> Result<Self> {
        let eph_secret = KemSecret::generate()?;
        let nonce = random_bytes::<32>()?;
        Ok(Self::from_parts(device, host_sign_pub, eph_secret, nonce, pair))
    }

    pub fn from_parts(
        device: &DeviceKey,
        host_sign_pub: [u8; 32],
        eph_secret: KemSecret,
        nonce: [u8; 32],
        pair: bool,
    ) -> Self {
        let cid_raw = computer_id_raw(&host_sign_pub);
        let device_pub = *device.public_bytes();
        let eph_pub = eph_secret.public();
        let sign_input = hs1_sign_input(&cid_raw, &device_pub, &eph_pub, &nonce);
        let sig = device.sign(&sign_input);
        let wire = HelloWire {
            t: "hello".to_string(),
            v: HANDSHAKE_VERSION,
            dk: b64url(&device_pub),
            ek: b64url(&eph_pub),
            n: b64url(&nonce),
            sig: b64url(&sig),
            pair: pair.then_some(true),
        };
        Self {
            wire,
            cid_raw,
            host_sign_pub,
            device_pub,
            eph_secret,
            eph_pub,
            nonce,
        }
    }

    /// Verifies the host's `welcome` signature, decapsulates `ct`, and derives per-direction keys.
    pub fn finish(self, welcome_ct_b64: &str, welcome_sig_b64: &str) -> Result<ChannelKeys> {
        let ct = unb64url_n::<KEM_CT>(welcome_ct_b64)?;
        let sig = unb64url_n::<64>(welcome_sig_b64)?;
        let th = transcript_hash(
            &self.cid_raw,
            &self.device_pub,
            &self.eph_pub,
            &self.nonce,
            &ct,
        );
        verify_ed25519(&self.host_sign_pub, &th, &sig)
            .map_err(|_| anyhow!("The computer's signature doesn't match."))?;
        let mut shared = self
            .eph_secret
            .decapsulate(&ct)
            .map_err(|_| anyhow!("Bad key exchange."))?;
        let keys = derive_channel_keys(&shared, &th)?;
        shared.zeroize();
        Ok(keys)
    }
}

pub fn hs1_sign_input(
    cid_raw: &[u8; 16],
    dk: &[u8; 32],
    ek_d: &[u8],
    nonce: &[u8; 32],
) -> Vec<u8> {
    [
        b"codync/hs1/v2".as_slice(),
        cid_raw,
        dk,
        ek_d,
        nonce,
    ]
    .concat()
}

pub fn transcript_hash(
    cid_raw: &[u8; 16],
    dk: &[u8; 32],
    ek_d: &[u8],
    nonce: &[u8; 32],
    ct: &[u8],
) -> [u8; 32] {
    sha256_parts(&[b"codync/hs2/v2", cid_raw, dk, ek_d, nonce, ct])
}

pub fn derive_channel_keys(shared: &[u8; 32], th: &[u8; 32]) -> Result<ChannelKeys> {
    let hk = Hkdf::<Sha256>::new(Some(th), shared);
    let mut d2h = [0u8; 32];
    let mut h2d = [0u8; 32];
    hk.expand(b"codync/d2h/v2", &mut d2h)
        .map_err(|_| anyhow!("HKDF d2h expand failed"))?;
    hk.expand(b"codync/h2d/v2", &mut h2d)
        .map_err(|_| anyhow!("HKDF h2d expand failed"))?;
    Ok(ChannelKeys { d2h, h2d })
}

/// §4.2 B: SAS commitment.
pub fn sas_commit(dk: &[u8; 32], device_nonce: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[b"codync/sascommit/v1", dk, device_nonce])
}

/// 6-digit verification code displayed on both the pairing client and remote host.
pub fn pair_check_code(dk: &[u8; 32], host_sign_pub: &[u8; 32]) -> String {
    let digest = sha256_parts(&[b"codync/pair-check/v1", dk, host_sign_pub]);
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{n:06}")
}

// ---- Encrypted frames (§6.3) ----

fn frame_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce.into()
}

fn frame_aad(counter: u64) -> Vec<u8> {
    [b"codync/frame/v1".as_slice(), &counter.to_be_bytes()].concat()
}

pub fn seal_frame(key: &[u8; 32], counter: u64, is_final: bool, chunk: &[u8]) -> Result<String> {
    let flag = if is_final { FLAG_FINAL } else { FLAG_MORE };
    let mut plaintext = Vec::with_capacity(1 + chunk.len());
    plaintext.push(flag);
    plaintext.extend_from_slice(chunk);

    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            &frame_nonce(counter),
            Payload {
                msg: &plaintext,
                aad: &frame_aad(counter),
            },
        )
        .map_err(|_| anyhow!("frame encryption failed"))?;
    Ok(b64url(&ciphertext))
}

pub fn open_frame(key: &[u8; 32], counter: u64, encoded: &str) -> Result<(bool, Vec<u8>)> {
    let ciphertext = unb64url(encoded)?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut plaintext = cipher
        .decrypt(
            &frame_nonce(counter),
            Payload {
                msg: &ciphertext,
                aad: &frame_aad(counter),
            },
        )
        .map_err(|_| anyhow!("frame decryption failed"))?;
    ensure!(!plaintext.is_empty(), "empty frame");
    let flag = plaintext.remove(0);
    match flag {
        FLAG_FINAL => Ok((true, plaintext)),
        FLAG_MORE => Ok((false, plaintext)),
        _ => bail!("bad frame flag"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFrame {
    pub t: String,
    pub c: u64,
    pub d: String,
}

/// Stateful bidirectional frame codec enforcing strict sequential counters, 256 KiB chunking,
/// and 16 MiB message reassembly limits.
pub struct FrameCodec {
    keys: ChannelKeys,
    send_counter: u64,
    recv_counter: u64,
    recv_buf: Vec<u8>,
}

impl FrameCodec {
    pub fn new(keys: ChannelKeys) -> Self {
        Self {
            keys,
            send_counter: 0,
            recv_counter: 0,
            recv_buf: Vec::new(),
        }
    }

    pub fn seal_json(&mut self, value: &serde_json::Value) -> Result<Vec<WireFrame>> {
        let bytes = serde_json::to_vec(value)?;
        self.seal_bytes(&bytes)
    }

    pub fn seal_bytes(&mut self, bytes: &[u8]) -> Result<Vec<WireFrame>> {
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[]]
        } else {
            bytes.chunks(CHUNK_SIZE).collect()
        };
        ensure!(
            self.send_counter + chunks.len() as u64 <= REKEY_AT,
            "send frame counter exhausted; rekey required"
        );
        let total = chunks.len();
        let mut frames = Vec::with_capacity(total);
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let c = self.send_counter;
            self.send_counter += 1;
            let d = seal_frame(&self.keys.d2h, c, idx + 1 == total, chunk)?;
            frames.push(WireFrame {
                t: "f".to_string(),
                c,
                d,
            });
        }
        Ok(frames)
    }

    pub fn open_frame_json(&mut self, counter: u64, data: &str) -> Result<Option<serde_json::Value>> {
        ensure!(self.recv_counter < REKEY_AT, "receive counter exhausted");
        ensure!(
            counter == self.recv_counter,
            "frame counter mismatch: got {counter}, expected {}",
            self.recv_counter
        );
        let (is_final, chunk) = open_frame(&self.keys.h2d, counter, data)?;
        self.recv_counter += 1;
        ensure!(
            self.recv_buf.len().saturating_add(chunk.len()) <= MAX_MESSAGE_SIZE,
            "reassembled message exceeds 16 MiB"
        );
        self.recv_buf.extend_from_slice(&chunk);
        if !is_final {
            return Ok(None);
        }
        let full = std::mem::take(&mut self.recv_buf);
        let parsed = serde_json::from_slice(&full)?;
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn load_vectors() -> Value {
        let raw = include_str!("../../../../docs/reference/fixtures/remote-relay-vectors.json");
        serde_json::from_str(raw).expect("valid vectors json")
    }

    #[test]
    fn matches_official_remote_relay_vectors_byte_for_byte() {
        let v = load_vectors();

        let host_sign_seed = unb64url_n::<32>(v["keys"]["hostSignSeed"].as_str().unwrap()).unwrap();
        let host_sign_key = DeviceKey::from_seed(host_sign_seed);
        let host_sign_pub = unb64url_n::<32>(v["keys"]["hostSignPub"].as_str().unwrap()).unwrap();
        assert_eq!(host_sign_key.public_bytes(), &host_sign_pub);

        let device_sign_seed =
            unb64url_n::<32>(v["keys"]["deviceSignSeed"].as_str().unwrap()).unwrap();
        let device_key = DeviceKey::from_seed(device_sign_seed);
        let device_pub = unb64url_n::<32>(v["keys"]["deviceSignPub"].as_str().unwrap()).unwrap();
        assert_eq!(device_key.public_bytes(), &device_pub);

        assert_eq!(
            computer_id(&host_sign_pub),
            v["keys"]["computerId"].as_str().unwrap()
        );

        let h = &v["handshake"];
        let device_eph_seed = unb64url_n::<32>(h["deviceEphSeed"].as_str().unwrap()).unwrap();
        let dev_eph = KemSecret::from_seed(device_eph_seed);
        assert_eq!(dev_eph.seed(), &device_eph_seed);
        let ek_d = dev_eph.public();
        assert_eq!(ek_d.len(), KEM_PUB);
        assert_eq!(b64url(&ek_d), h["deviceEphPub"].as_str().unwrap());

        let nonce = unb64url_n::<32>(h["n"].as_str().unwrap()).unwrap();
        let cid_raw = computer_id_raw(&host_sign_pub);
        let hs1 = hs1_sign_input(&cid_raw, &device_pub, &ek_d, &nonce);
        assert_eq!(b64url(&hs1), h["hs1SignInput"].as_str().unwrap());

        let hello = DeviceHello::from_parts(&device_key, host_sign_pub, dev_eph, nonce, false);
        assert_eq!(hello.wire.v, 2);
        assert_eq!(hello.wire.ek, h["deviceEphPub"].as_str().unwrap());
        assert_eq!(hello.wire.sig, h["hs1Sig"].as_str().unwrap());

        let encaps_rand = unb64url_n::<64>(h["hostEncapsRandomness"].as_str().unwrap()).unwrap();
        let (ct, ss) = kem_encapsulate_with(&ek_d, &encaps_rand).unwrap();
        assert_eq!(ct.len(), KEM_CT);
        assert_eq!(b64url(&ct), h["ct"].as_str().unwrap());
        assert_eq!(b64url(&ss), h["sharedSecret"].as_str().unwrap());

        let th = transcript_hash(&cid_raw, &device_pub, &ek_d, &nonce, &ct);
        assert_eq!(b64url(&th), h["transcriptHash"].as_str().unwrap());
        assert_eq!(
            b64url(&host_sign_key.sign(&th)),
            h["hs2Sig"].as_str().unwrap()
        );

        let keys = hello
            .finish(h["ct"].as_str().unwrap(), h["hs2Sig"].as_str().unwrap())
            .expect("welcome verification succeeds");

        assert_eq!(b64url(&keys.d2h), h["kD2H"].as_str().unwrap());
        assert_eq!(b64url(&keys.h2d), h["kH2D"].as_str().unwrap());

        // Verify all frame vectors (seal + open).
        for frame in v["frames"].as_array().unwrap() {
            let dir = frame["dir"].as_str().unwrap();
            let c = frame["c"].as_u64().unwrap();
            let is_final = frame["final"].as_bool().unwrap();
            let message = frame["message"].as_str().unwrap().as_bytes();
            let expected_d = frame["d"].as_str().unwrap();
            let key = if dir == "d2h" { &keys.d2h } else { &keys.h2d };

            let sealed = seal_frame(key, c, is_final, message).unwrap();
            assert_eq!(sealed, expected_d, "seal mismatch for dir={dir} c={c}");

            let (got_final, got_chunk) = open_frame(key, c, expected_d).unwrap();
            assert_eq!(got_final, is_final);
            assert_eq!(got_chunk, message);
        }

        // SAS commit & pair check code.
        let sas_dev_nonce = unb64url_n::<32>(v["sas"]["deviceNonce"].as_str().unwrap()).unwrap();
        assert_eq!(
            b64url(&sas_commit(&device_pub, &sas_dev_nonce)),
            v["sas"]["commit"].as_str().unwrap()
        );
        assert_eq!(
            pair_check_code(&device_pub, &host_sign_pub),
            v["pairCheck"]["code"].as_str().unwrap()
        );
    }

    #[test]
    fn rejects_short_ciphertext_wrong_signature_and_classical_key() {
        let host_key = DeviceKey::from_seed([0x11; 32]);
        let wrong_host = DeviceKey::from_seed([0x12; 32]);
        let device_key = DeviceKey::from_seed([0x22; 32]);

        let hello_ek = DeviceHello::new(&device_key, *host_key.public_bytes(), false).unwrap();
        let ek_d = unb64url(&hello_ek.wire.ek).unwrap();
        assert_eq!(ek_d.len(), KEM_PUB);
        // A classical 32-byte key must be refused by X-Wing encapsulation.
        assert!(kem_encapsulate(&ek_d[..32]).is_err());

        // Randomized live encapsulation succeeds and differs from fixed vectors; short ct must fail.
        let (ct, _) = kem_encapsulate(&ek_d).unwrap();
        assert_eq!(ct.len(), KEM_CT);
        let nonce = unb64url_n::<32>(&hello_ek.wire.n).unwrap();
        let cid_raw = computer_id_raw(host_key.public_bytes());
        let th = transcript_hash(&cid_raw, device_key.public_bytes(), &ek_d, &nonce, &ct);
        let wrong_sig = wrong_host.sign(&th);
        assert!(hello_ek.finish(&b64url(&ct), &b64url(&wrong_sig)).is_err());

        let hello_short = DeviceHello::new(&device_key, *host_key.public_bytes(), false).unwrap();
        let ek_d2 = unb64url(&hello_short.wire.ek).unwrap();
        let (ct2, _) = kem_encapsulate(&ek_d2).unwrap();
        let short_ct = &ct2[..32];
        let nonce2 = unb64url_n::<32>(&hello_short.wire.n).unwrap();
        let th2 = transcript_hash(
            &cid_raw,
            device_key.public_bytes(),
            &ek_d2,
            &nonce2,
            short_ct,
        );
        let sig2 = host_key.sign(&th2);
        assert!(hello_short
            .finish(&b64url(short_ct), &b64url(&sig2))
            .is_err());
    }

    #[test]
    fn frame_codec_chunks_and_reassembles_large_payloads_and_rejects_tampering() {
        let keys_a = ChannelKeys {
            d2h: [0x11; 32],
            h2d: [0x22; 32],
        };
        let keys_b = ChannelKeys {
            d2h: [0x22; 32],
            h2d: [0x11; 32],
        };
        let mut sender = FrameCodec::new(keys_a);
        let mut receiver = FrameCodec::new(keys_b);

        let large_text = "x".repeat(CHUNK_SIZE * 2 + 123);
        let msg = serde_json::json!({ "id": 7, "ok": { "blob": large_text } });
        let frames = sender.seal_json(&msg).unwrap();
        assert_eq!(frames.len(), 3);

        assert!(receiver
            .open_frame_json(frames[0].c, &frames[0].d)
            .unwrap()
            .is_none());
        assert!(receiver
            .open_frame_json(frames[1].c, &frames[1].d)
            .unwrap()
            .is_none());
        let decoded = receiver
            .open_frame_json(frames[2].c, &frames[2].d)
            .unwrap()
            .expect("final chunk yields message");
        assert_eq!(decoded, msg);

        // Counter gap must fail.
        let next = sender.seal_json(&serde_json::json!({"id": 8})).unwrap();
        assert!(receiver
            .open_frame_json(next[0].c + 1, &next[0].d)
            .is_err());
    }
}
