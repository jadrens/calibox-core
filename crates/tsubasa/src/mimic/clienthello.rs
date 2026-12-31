// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Chrome 158 TLS 1.3 QUIC & TCP ClientHello/ServerHello template engine and parser matching
//! `internal/mimic/{clienthello,serverhello,template,chrome,carrier}.go` and `PROTOCOL.md` §§8-9.

use std::sync::OnceLock;

use anyhow::{Result, bail, ensure};
use rand::RngCore;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::mimic::quic::append_varint;
use crate::pq::{HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE};

/// TLS extension identifiers used by the QUIC and TLS 1.3 mimic carriers.
pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_ALPN: u16 = 16;
pub const EXT_PADDING: u16 = 21;
pub const EXT_PRE_SHARED_KEY: u16 = 41;
pub const EXT_EARLY_DATA: u16 = 42;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_QUIC_TRANSPORT_PARAMS: u16 = 57;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// TLS named groups carried in `key_share`.
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

/// Hybrid key share sizes: `ML-KEM-768 || X25519`.
pub const X25519_SHARE_LEN: usize = 32;
pub const HYBRID_CLIENT_SHARE_LEN: usize = HYBRID_KEM_KEY_SIZE + X25519_SHARE_LEN; // 1216
pub const HYBRID_SERVER_SHARE_LEN: usize = HYBRID_KEM_CIPHER_SIZE + X25519_SHARE_LEN; // 1120

/// TLS 1.3 cipher suites supported for ServerHello negotiation.
pub const SUITE_AES_128_GCM_SHA256: u16 = 0x1301;
pub const SUITE_AES_256_GCM_SHA384: u16 = 0x1302;
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const VERSION_TLS13: u16 = 0x0304;
const LEGACY_VERSION: u16 = 0x0303;

/// Length of the nonce prefix inside the outer `encrypted_client_hello` payload.
pub const ECH_NONCE_LEN: usize = 12;

/// Valid outer `encrypted_client_hello` payload lengths matching Chrome placeholders.
pub const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];

/// SHA-256("HelloRetryRequest") (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// RFC 8446 §4.1.3 downgrade sentinel suffixes (never emitted or accepted in TLS 1.3).
const DOWNGRADE_TLS12: &[u8; 8] = b"DOWNGRD\x01";
const DOWNGRADE_TLS11: &[u8; 8] = b"DOWNGRD\x00";

/// Verbatim Chrome 158 QUIC ClientHello capture (`internal/mimic/chrome/quic_clienthello_158.hex`).
const CHROME_QUIC_CLIENTHELLO_158_HEX: &str = "01000775030373960b15ebf21754e5ea06260d71534322987ff1fb6f9430353d67ac3670b9dd00000613011302130301000746001000050003026833000a000a000811ec001d00170018002b0003020304ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f44cd00050003026833001b0003020002003304ea04e811ec04c071e2c3b6393a78b229fa5176da4918857262c97733ca3c8902ecb7fd5118c05aaef32b1f79f97f851375e5e1a2c535b115cbb82b3b1fba66263ae6cf089a382ddb9495018e99c0b7b87b011a33926df1632ef09eefd60bcf864f5446874b618de20208494035c9a64b60647a2accac1a77725d5cc4f43cb8001c2c2bd13cec879d63b8ae3665c423c0a413e73ef8322434c15c5dd5702ba67d0f422e9da61931121111a834de402565a50cf6456381e227a77033bb59bb04fc52f19b1b2596b80cc6c3236cc9e37b69aaa82787ba81856594d01c9f2f0902e7da40bf82c4e15aba81e9202b870349938cc174c7d1620ba7f0059ec59e30a68186f1566c8c95e68a9746181aca170875a52894019f524c67d1791bd01b53b7ea338c2833c1fa1d6026244f035046f886003299cf30c92db3261976973e3711ec5bcc26053c2aca18e5ca0f77f71e709a12848868a75c457ef9705ab0c92a16490969024e46b3f6595b7c78af1cf1adaea2550a949b688674820687ab3cb2e0b74579e554696a36fd03519d528d25f385d0339066f820f727a42e18b2365bb2878334c55aafdc31ce1ec5532e500681d85b3c4ba6c3a14478546cbd25103a178a376cb2dc1b0e658a7bfafa4c00344a8684cd43f654edcc311bc4a4363032a9ac6ff1a52101086217f1cc061259d22552a0164efe8241fa2c28e0c18dac3584ff91506561b8c356ab80601d71f19617a312f31a4328d269d7b3c52f3c462259a06bc56c72d81f2534c805363e5cf605de3734c7e48c8183c2f4a18b1f878585696d3a9c31a85b7babb18705c25383f58b18176428daac0507a8c73aa67abb8cbbb1126bb6b85b113898a83a1353c120f491b011193a3212619a981f591f2bd001eb3984b86c62e6ac9ece16987428acc568725b92649ce070309b6af5abcc7f1a0adc447ddecc81410731fa848a2bf9a1a682b8dac4984b8c266ddba120f8c8c20394c8844a9a2c68fba59b14e738f03b558ee47977561c57e186c2155d485752d82567bf636525e0c7dda730a9a69f4986226c19018969a9677b0e3dc3cfc3aa278437c524c67d9dca4822479246dc17a8faa49a88240457674a2728e5a7325c57c35ff31067a87d0b4601f494855664b225624f397c8390f1363c45c986d612f3921bba650a7ecb1041f33688a82a56679ead054d6acac94e442c44d23008d894d191534fc663de40c8f961700b18c552b8c631fc1d1f58c34d5277811490d953c1b26b73dc228b8ba317085b070ea7283a70291eb7236306a3b6b29f33310f98f835e7c383a7f2802e3614de970a57f1135da06bbde70d205964b4703c0b03982871951b22af8f547e953164fa434e5b30538494873864607bc330066a1ce0b825a4caccfcf45a1d002c19247c9ab7bbcb9c38fee156bb7769892592285637e00b0646e8ad60693f84d332b90150b6b9aa3280b7d36105d0d912a20c664e759a4e69a5954267482c649a46a15106907b790016682af9a341bf8160e159647b0a0bda8a45c7380bdd361e0de34bd42873165296cb3850390502e150bde862a1db596b73f88783a88f19d6cc6c36c9d7b727c68338dff5c85cf1195edbc5c7d97786944a8182ac94884d078c89dcdfc01e15d19b9a509eee40017f8b843b75ead8deb3a7e20c936da544c903b2c1999257799cd1dd748024cc94a63398a4fe55698529ac34943d001d0020e5ad63857fbdc763a7bafd1b91febc64bd39f9db0bbf6e3fdb07cd2e0746ef6a002d000201010039005a09024067050480600000110c00000001000000018a0a2afa080240640f00040480f000000604806000000104800075307128044f524947c6b47e9df7ef7f9c0a19a61ee6e3936d903dbe030245c0070480600000200480010000000d00140012040308040401050308050501080606010201fe0d00da00000100012400202f54522531af45642e3d76d4c24bb5e0509167fbfda419421de73a2f94ac8a7700b024006e3a9451b6d386e77d377de0148b5fbc2b349d79eb0ade29f432f76f5435204ec9747fe0051c37d9e8136edd16fa33d97577729a0fecfce208aadecc6ede9e75cc62ce479d7902b4272a357ab8b30d534bae81282d5218d801449d0298c2f41b8f4b4dd123c0841a9b5cd49fbab6fe1cbcb9afa48d7215ef5a39c0c7207c05589be0e9be75d150ee6b639f5107e12ac0ebbf3420f715ae2450387346bc8a703b9cf37bf6deb741b96bc0dbd59b510000000e000c000009612e6578616d706c65";

/// Verbatim Chrome 158 TCP/TLS ClientHello capture (`internal/mimic/chrome/tls_clienthello_158.hex`).
const CHROME_TLS_CLIENTHELLO_158_HEX: &str = "010007740303cdb69d88efd4471b4e8baba525a38b0485cf45ccab625629b08ca5dc4487436a202d5e231e8b31c49af6a9b14c9dbd6de1b908516f4ef6c388a95fe5b6819256d100208a8a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f00350100070b5a5a000000120000ff01000100001b000302000200050005010000000044cd0005000302683200230000fe0d00ba00000100012a0020c47aae61fac308d2d5925158d2c80ce4a75629e071e214008a388321e256bb650090c1ba1b053cac7a2dc2b22d8bce59abdb11b1414b1190ba6a89214e0cb818bd63da84d681d16ba9935ac31664eb7edad02579d45ee4ec853e2759f6aa56bc89c46eb3e1062759f3718ce5c8e03aec960929844d33e7eee990615c98f33d10277ddfd8747dd36ef4fa00657732cd697ff55dc53f4643efcc102814f1d787539376110e222a2f96734c8dd51de6e0f7c5e0002d00020101003304ef04edeaea00010011ec04c056308a7db238de060f3bd3134d290e573ba9e1f276a9b2accde9c7894207ac85897920b07c5b5f93d0441c777fd4754a8c323ddf1b41b79c870e5a75899581205c7b65e13ae5513eb62a388b559ff095c191986b68820eb4834640b120e320b2ff0768bc4589bb38427482c755eab73bf709093a41bcdb2f8ebcc291a2022e1b9dce910fd3013c53a890e5168726cc8cf0f9bdd63355956124900a789867543b666e8fb114cc295a12764ecbc8caded7377036a145bc911c3c60aef93e7a591b8806b3188c4225050fe8608652320139c55d432712c846b09fc45cfa3bca6ff7171d794f1b169861b0af136997334721c2f0cc84a1ced10b5162576ee1866aa44301d467a46a1a2cc75aa131fc1983b732cc82a1199603bc870de6996c8dfb9362c89fc1014afe9a02a06460b1c16ea5f61026084837944e894599d46c099ac1036c00aef77ca5875105f665c3f821055a97b97067afdb460f0d276f9f94c2bc190158ab6eabc32aa44928df50178e574be0d51b8a743f32b065af345149413f1c776893594c9f6a9eac57b5c88b7beb80982a7cbc90d9604362a256ebb4334239f29cb87f721acf5aa5519a911a3271d1e6583b33ca05277450a65762309908a21243f42bddd73bb7259193095fc81c9235e73e96e11c2e9b00e1525c826ac035778fc4b0a1f6399514671498653cf64110ce448ddef866bbb41c0d4c90aca489fa9c83c1dcc64fc69aa0c097c48bcc01fc3c0f7044de91a38d70b719698e97978c4ed44e89bb15ca434ecf2097fdc250991828c380ab3387cf2147494b17a1509c8c5a796ada228116c952d963876072b439c444020761472b2b44029807a276031c60bd51c43677189742115b6634ea87795880a6596a93eb9cc14d287ac33bcfa3944fd3d937f61519c0d2a4c04a8b8866a8b7e7435271972d7098bec8030ab61e951c8cbe351baf22393e53cb6f2a01c4273ab5259a12da83d74a7a5f60ab5b892457a242464b9284eb4f4112138218cc1e938bf68116c7da84cb33b0e3a30ceb1b8731058d1ed22bf668608a3c78823510b9063a56949a76f54e02381faa491248a89696c9106cfb052bba399588aae49ab46c2b3370c8c56b5a14b530cb14f7670616455b5671e9d96571cab7d50aca3287139f2875cd3293f7fbbaef9631d3f63b6d67af9446b99c2465c52a0fb223ab403c731f01611aab505e2b0d356bc1c955aaf74530a8740765a4b975325b3aa5a6b4dc08d4fcace1e94be37890c8fb7e31fa8fb23053da69b876529d9ec96d5dda79f964045d5298d2d20602333b1c489cd4117eb2f7a59c1c430d512f7c4a8ccb2c4edf56cc6cc353e92bcd45ba39c1a6ca1e0ab432d09a8945c048cb44cf115f1eb00d40d80e9e698c8acb5735ccae4a126e11953e7a5a5e566aca41f47ded2aa454e3058e693d9323a7b6fab8c86482e80b060dcab3e4752b917954b1b7acce732b71cb9b465931d3612331050d6a5b5b31ebac0930775ae88ae451114dc651de44af1871ae927584aaa6c60ff262af4a927209155ad42d29c0cec8b51450f70e95d899cf25cd72e93439ca4c401c581258c1ba964bc534186c1498e0677ee3a270e311042cf4aa19842167f8f7e4a9454c0893f9f8d67b9941a39123e519d943f8946ebf13706341bc4943065e76296c4a79ac8002888837ceb3fab7143b64351b8111589ba254ab0308001d0020fcafb4080c6dfd9f3bf0d6e7c03dc9ca9ba0722247963fd5dc6ddb1d6c4db60f002b0007060a0a03040303000a000c000aeaea11ec001d001700180010000e000c02683208687474702f312e31000b00020100000d001a00183a3a09040905090604030804040105030805050108060601ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f0000000e000c000009612e6578616d706c65001700009a9a000100";

/// Reports whether `v` is an RFC 8701 GREASE reserved value.
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Reports whether `n` is one of the four browser ECH placeholder payload lengths.
pub fn is_ech_payload_len(n: usize) -> bool {
    ECH_PAYLOAD_LENS.contains(&n)
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert!(bytes.len().is_multiple_of(2));
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    };
    (0..bytes.len())
        .step_by(2)
        .map(|i| (nibble(bytes[i]) << 4) | nibble(bytes[i + 1]))
        .collect()
}

struct Reader<'a> {
    b: &'a [u8],
    bad: bool,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, bad: false }
    }

    fn bytes(&mut self, n: usize) -> &'a [u8] {
        if self.bad || n > self.b.len() {
            self.bad = true;
            return &[];
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        head
    }

    fn u8(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    fn u16(&mut self) -> u16 {
        let s = self.bytes(2);
        if s.len() == 2 {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            0
        }
    }

    fn vec8(&mut self) -> &'a [u8] {
        let n = usize::from(self.u8());
        self.bytes(n)
    }

    fn vec16(&mut self) -> &'a [u8] {
        let n = usize::from(self.u16());
        self.bytes(n)
    }
}

/// Parsed TLS 1.3 ClientHello handshake message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedClientHello {
    /// Returns the body of the first extension matching `typ`.
    pub fn extension(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.as_slice())
    }

    /// Returns the SNI host name, or an empty string if absent.
    pub fn server_name(&self) -> String {
        let Some(data) = self.extension(EXT_SERVER_NAME) else {
            return String::new();
        };
        let mut r = Reader::new(data);
        let list_bytes = r.vec16();
        let mut list = Reader::new(list_bytes);
        while !list.b.is_empty() && !list.bad {
            let kind = list.u8();
            let name = list.vec16();
            if kind == 0 && !list.bad {
                return String::from_utf8_lossy(name).into_owned();
            }
        }
        String::new()
    }

    /// Returns all `(group, key_exchange)` entries from `key_share`.
    pub fn key_shares(&self) -> Vec<(u16, &[u8])> {
        let Some(data) = self.extension(EXT_KEY_SHARE) else {
            return Vec::new();
        };
        let mut r = Reader::new(data);
        let list_bytes = r.vec16();
        let mut list = Reader::new(list_bytes);
        let mut out = Vec::new();
        while !list.b.is_empty() {
            let g = list.u16();
            let k = list.vec16();
            if list.bad {
                return Vec::new();
            }
            out.push((g, k));
        }
        out
    }

    /// Returns the TLS versions offered in `supported_versions`.
    pub fn supported_versions(&self) -> Vec<u16> {
        let Some(d) = self.extension(EXT_SUPPORTED_VERSIONS) else {
            return Vec::new();
        };
        if d.is_empty() || usize::from(d[0]) != d.len() - 1 || !(d.len() - 1).is_multiple_of(2) {
            return Vec::new();
        }
        d[1..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    /// Extracts `(x25519, kem_key, ech_payload, server_name)` if this is a valid mimic ClientHello.
    ///
    /// Accepts both 313+ two-key ClientHellos (`standalone_x != hybrid[1184..]`) and
    /// 310/312 one-key ClientHellos (`standalone_x == hybrid[1184..]`), reading `ephC`
    /// from the `0x11ec` hybrid share (`hybrid[1184..1216]`).
    #[allow(clippy::type_complexity)]
    pub fn extract_mimic_fields(&self) -> Option<([u8; 32], Vec<u8>, Vec<u8>, String)> {
        let shares = self.key_shares();
        let hybrid = shares
            .iter()
            .find(|(g, k)| *g == GROUP_X25519_MLKEM768 && k.len() == HYBRID_CLIENT_SHARE_LEN)?
            .1;
        if !shares
            .iter()
            .any(|(g, k)| *g == GROUP_X25519 && k.len() == X25519_SHARE_LEN)
        {
            return None;
        }
        let ech_ext = self.extension(EXT_ENCRYPTED_CLIENT_HELLO)?;
        let ech_payload = parse_ech_body(ech_ext)?;
        if !is_ech_payload_len(ech_payload.len()) {
            return None;
        }
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&hybrid[HYBRID_KEM_KEY_SIZE..]);
        let kem_key = hybrid[..HYBRID_KEM_KEY_SIZE].to_vec();
        Some((x25519, kem_key, ech_payload.to_vec(), self.server_name()))
    }

    pub(crate) fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(2048);
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for s in &self.cipher_suites {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.push(self.compression.len() as u8);
        body.extend_from_slice(&self.compression);

        let mut exts = Vec::with_capacity(1900);
        for (typ, data) in &self.extensions {
            exts.extend_from_slice(&typ.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let len = body.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push(1);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
        out.extend_from_slice(&body);
        out
    }
}

/// Parses a TLS 1.3 ClientHello handshake message, returning `(parsed, bytes_consumed)`.
pub fn parse_client_hello(b: &[u8]) -> Result<(ParsedClientHello, usize)> {
    ensure!(b.len() >= 4 && b[0] == 1, "mimic: malformed ClientHello");
    let n = (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]);
    ensure!(n <= b.len() - 4, "mimic: truncated ClientHello");
    let mut r = Reader::new(&b[4..4 + n]);
    let version = r.u16();
    let rnd = r.bytes(32);
    let session_id = r.vec8().to_vec();
    let suites = r.vec16();
    let compression = r.vec8().to_vec();
    let exts_raw = r.vec16();
    ensure!(
        !r.bad && r.b.is_empty() && suites.len().is_multiple_of(2),
        "mimic: malformed ClientHello body"
    );
    let mut random = [0u8; 32];
    random.copy_from_slice(rnd);
    let cipher_suites = suites
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    let mut er = Reader::new(exts_raw);
    let mut extensions = Vec::new();
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16();
        ensure!(!er.bad, "mimic: malformed ClientHello extension");
        extensions.push((t, d.to_vec()));
    }
    Ok((
        ParsedClientHello {
            version,
            random,
            session_id,
            cipher_suites,
            compression,
            extensions,
        },
        4 + n,
    ))
}

/// Parses a ClientHello and extracts `(x25519, kem_key, ech_payload, server_name)`.
#[allow(clippy::type_complexity)]
pub fn parse_client_hello_fields(b: &[u8]) -> Result<([u8; 32], Vec<u8>, Vec<u8>, String)> {
    let (ch, _) = parse_client_hello(b)?;
    ch.extract_mimic_fields()
        .ok_or_else(|| anyhow::anyhow!("mimic: ClientHello missing hybrid key share or valid ECH"))
}

/// Best-effort extracts the SNI host name from a raw TLS ClientHello handshake body.
pub fn asked_name(hello_handshake: &[u8]) -> String {
    parse_client_hello(hello_handshake)
        .map(|(ch, _)| ch.server_name())
        .unwrap_or_default()
}

/// Builds an outer `encrypted_client_hello` extension body (HKDF-SHA256, AES-128-GCM).
pub fn ech_body(config: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(10 + enc.len() + payload.len());
    b.push(0); // outer
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.push(config);
    b.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    b.extend_from_slice(enc);
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

/// Extracts the payload from an outer `encrypted_client_hello` extension body.
pub fn parse_ech_body(b: &[u8]) -> Option<&[u8]> {
    let mut r = Reader::new(b);
    if r.u8() != 0 {
        return None;
    }
    let _kdf = r.u16();
    let _aead = r.u16();
    let _cfg = r.u8();
    let _enc = r.vec16();
    let payload = r.vec16();
    if r.bad || !r.b.is_empty() {
        return None;
    }
    Some(payload)
}

/// Generates `(alone_x25519, ech_enc_x25519)` as genuine Curve25519 public keys.
/// When `one_key` is `true` (for <= 312.25 server compatibility), `alone_x25519` repeats `hybrid_x25519`.
pub fn draw_x25519_shares(hybrid_x25519: &[u8; 32], one_key: bool) -> ([u8; 32], [u8; 32]) {
    let alone_sec = StaticSecret::random_from_rng(OsRng);
    let enc_sec = StaticSecret::random_from_rng(OsRng);
    let alone = if one_key {
        *hybrid_x25519
    } else {
        PublicKey::from(&alone_sec).to_bytes()
    };
    let enc = PublicKey::from(&enc_sec).to_bytes();
    (alone, enc)
}

/// Returns `(ticket_len, token_len)` mimicking Chrome's resumption state for `name`.
pub fn given_before(name: &str) -> (usize, usize) {
    for domain in [
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "youtube.com",
        "ytimg.com",
    ] {
        if name == domain || name.strip_suffix(domain).is_some_and(|p| p.ends_with('.')) {
            return (416 + name.len(), 70);
        }
    }
    (192, 0)
}

fn build_sni(name: &str) -> Vec<u8> {
    let nb = name.as_bytes();
    let entry_len = 1 + 2 + nb.len();
    let mut out = Vec::with_capacity(2 + entry_len);
    out.extend_from_slice(&(entry_len as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    out.extend_from_slice(nb);
    out
}

fn offer_ticket(ticket: &[u8]) -> Vec<u8> {
    let mut age = [0u8; 4];
    let mut binder = [0u8; 32];
    OsRng.fill_bytes(&mut age);
    OsRng.fill_bytes(&mut binder);
    let ids_len = (2 + ticket.len() + age.len()) as u16;
    let binders_len = (1 + binder.len()) as u16;
    let mut b = Vec::with_capacity(2 + usize::from(ids_len) + 2 + usize::from(binders_len));
    b.extend_from_slice(&ids_len.to_be_bytes());
    b.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    b.extend_from_slice(ticket);
    b.extend_from_slice(&age);
    b.extend_from_slice(&binders_len.to_be_bytes());
    b.push(binder.len() as u8);
    b.extend_from_slice(&binder);
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReservedUse {
    None = 0,
    Suite = 1,
    Group = 2,
    Version = 3,
    SigAlg = 4,
    ExtFirst = 5,
    ExtLast = 6,
}

const RESERVED_USES: usize = 7;

fn draw_reserved() -> [u16; RESERVED_USES] {
    let mut v = [0u16; RESERVED_USES];
    for slot in &mut v {
        let b = (((OsRng.next_u32() & 0x0f) as u16) << 4) | 0x0a;
        *slot = (b << 8) | b;
    }
    if v[ReservedUse::ExtLast as usize] == v[ReservedUse::ExtFirst as usize] {
        v[ReservedUse::ExtLast as usize] ^= 0x1010;
    }
    v
}

fn reserved_in(body: &[u8], from: usize) -> Vec<usize> {
    let mut at = Vec::new();
    let mut i = from;
    while i + 1 < body.len() {
        if is_grease(u16::from_be_bytes([body[i], body[i + 1]])) {
            at.push(i);
        }
        i += 2;
    }
    at
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotKind {
    Fixed,
    KeyShare,
    Sni,
    QuicParams,
    Ech,
}

#[derive(Clone, Debug)]
struct TmplExt {
    typ: u16,
    slot: SlotKind,
    fixed: Vec<u8>,
    reserved_at: Vec<usize>,
    reserved: ReservedUse,
    pin: i8,
}

/// Captured browser ClientHello template matching `internal/mimic/template.go`.
#[derive(Clone, Debug)]
pub struct Template {
    version: u16,
    session_id_len: usize,
    cipher_suites: Vec<u16>,
    compression: Vec<u8>,
    exts: Vec<TmplExt>,
    hybrid_group: u16,
    hybrid_len: usize,
    x25519_len: usize,
    reserved_key: Option<Vec<u8>>,
}

/// Dynamic connection values filled into a [`Template`].
pub struct Fill<'a> {
    pub random: [u8; 32],
    pub session_id: &'a [u8],
    pub server_name: &'a str,
    pub hybrid_key: &'a [u8],
    pub x25519_key: &'a [u8],
    pub quic_params: &'a [u8],
    pub ech_body: &'a [u8],
    pub ticket: Option<&'a [u8]>,
    pub early: bool,
}

impl Template {
    pub fn from_capture(raw: &[u8]) -> Result<Self> {
        let (h, n) = parse_client_hello(raw)?;
        ensure!(n == raw.len(), "mimic: trailing bytes after ClientHello");
        let mut hybrid_group = 0u16;
        let mut hybrid_len = 0usize;
        let mut x25519_len = 0usize;
        let mut reserved_key = None;

        for (i, (group, key)) in h.key_shares().into_iter().enumerate() {
            if group == GROUP_X25519_MLKEM768 {
                hybrid_group = group;
                hybrid_len = key.len();
            } else if group == GROUP_X25519 {
                x25519_len = key.len();
            } else if is_grease(group) && i == 0 {
                reserved_key = Some(key.to_vec());
            } else {
                bail!("mimic: captured ClientHello has unsupported key share {group:#06x}");
            }
        }
        ensure!(
            hybrid_group != 0,
            "mimic: captured ClientHello has no hybrid key share"
        );

        let ext_count = h.extensions.len();
        let mut exts = Vec::with_capacity(ext_count);
        for (i, (typ, data)) in h.extensions.into_iter().enumerate() {
            let mut te = TmplExt {
                typ,
                slot: SlotKind::Fixed,
                fixed: Vec::new(),
                reserved_at: Vec::new(),
                reserved: ReservedUse::None,
                pin: 0,
            };
            match typ {
                EXT_KEY_SHARE => te.slot = SlotKind::KeyShare,
                EXT_SERVER_NAME => te.slot = SlotKind::Sni,
                EXT_QUIC_TRANSPORT_PARAMS => te.slot = SlotKind::QuicParams,
                EXT_ENCRYPTED_CLIENT_HELLO => te.slot = SlotKind::Ech,
                t if is_grease(t) => {
                    te.fixed = data;
                    if i == 0 {
                        te.reserved = ReservedUse::ExtFirst;
                        te.pin = -1;
                    } else if i + 1 == ext_count {
                        te.reserved = ReservedUse::ExtLast;
                        te.pin = 1;
                    } else {
                        bail!("mimic: GREASE extension is neither first nor last");
                    }
                }
                _ => {
                    match typ {
                        EXT_SUPPORTED_GROUPS => {
                            te.reserved = ReservedUse::Group;
                            te.reserved_at = reserved_in(&data, 2);
                        }
                        EXT_SUPPORTED_VERSIONS => {
                            te.reserved = ReservedUse::Version;
                            te.reserved_at = reserved_in(&data, 1);
                        }
                        EXT_SIGNATURE_ALGORITHMS => {
                            te.reserved = ReservedUse::SigAlg;
                            te.reserved_at = reserved_in(&data, 2);
                        }
                        _ => {}
                    }
                    te.fixed = data;
                }
            }
            exts.push(te);
        }

        Ok(Self {
            version: h.version,
            session_id_len: h.session_id.len(),
            cipher_suites: h.cipher_suites,
            compression: h.compression,
            exts,
            hybrid_group,
            hybrid_len,
            x25519_len,
            reserved_key,
        })
    }

    pub fn build(&self, f: &Fill<'_>) -> Result<Vec<u8>> {
        ensure!(
            f.hybrid_key.len() == self.hybrid_len,
            "mimic: HybridKey length mismatch ({}, want {})",
            f.hybrid_key.len(),
            self.hybrid_len
        );
        ensure!(
            f.session_id.len() == self.session_id_len,
            "mimic: SessionID length mismatch ({}, want {})",
            f.session_id.len(),
            self.session_id_len
        );
        ensure!(
            f.x25519_key.len() == self.x25519_len,
            "mimic: X25519Key length mismatch ({}, want {})",
            f.x25519_key.len(),
            self.x25519_len
        );

        let rv = draw_reserved();
        let order = self.draw_order();

        let mut suites = self.cipher_suites.clone();
        for cs in &mut suites {
            if is_grease(*cs) {
                *cs = rv[ReservedUse::Suite as usize];
            }
        }

        let mut extensions = Vec::with_capacity(order.len() + 2);
        for idx in order {
            let te = &self.exts[idx];
            let mut typ = te.typ;
            let body = match te.slot {
                SlotKind::Sni => build_sni(f.server_name),
                SlotKind::KeyShare => self.build_key_share(f, rv[ReservedUse::Group as usize]),
                SlotKind::QuicParams => f.quic_params.to_vec(),
                SlotKind::Ech => f.ech_body.to_vec(),
                SlotKind::Fixed => {
                    if te.pin != 0 {
                        typ = rv[te.reserved as usize];
                    }
                    let mut b = te.fixed.clone();
                    if !te.reserved_at.is_empty() {
                        let g = rv[te.reserved as usize].to_be_bytes();
                        for &at in &te.reserved_at {
                            b[at] = g[0];
                            b[at + 1] = g[1];
                        }
                    }
                    b
                }
            };
            extensions.push((typ, body));
        }

        if f.early {
            let pos = (OsRng.next_u32() as usize) % (extensions.len() + 1);
            extensions.insert(pos, (EXT_EARLY_DATA, Vec::new()));
        }
        if let Some(ticket) = f.ticket {
            extensions.push((EXT_PRE_SHARED_KEY, offer_ticket(ticket)));
        }

        let hello = ParsedClientHello {
            version: self.version,
            random: f.random,
            session_id: f.session_id.to_vec(),
            cipher_suites: suites,
            compression: self.compression.clone(),
            extensions,
        };
        Ok(hello.marshal())
    }

    fn draw_order(&self) -> Vec<usize> {
        let mut first = Vec::new();
        let mut free = Vec::new();
        let mut last = Vec::new();
        let mut psk = Vec::new();
        for (i, e) in self.exts.iter().enumerate() {
            if e.typ == EXT_PRE_SHARED_KEY {
                psk.push(i);
            } else if e.pin < 0 {
                first.push(i);
            } else if e.pin > 0 {
                last.push(i);
            } else {
                free.push(i);
            }
        }
        free.shuffle(&mut OsRng);
        first.extend(free);
        first.extend(last);
        first.extend(psk);
        first
    }

    fn build_key_share(&self, f: &Fill<'_>, reserved_group: u16) -> Vec<u8> {
        let mut list = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN + X25519_SHARE_LEN + 16);
        let mut add = |group: u16, key: &[u8]| {
            list.extend_from_slice(&group.to_be_bytes());
            list.extend_from_slice(&(key.len() as u16).to_be_bytes());
            list.extend_from_slice(key);
        };
        if let Some(ref rk) = self.reserved_key {
            add(reserved_group, rk);
        }
        add(self.hybrid_group, f.hybrid_key);
        if self.x25519_len > 0 {
            add(GROUP_X25519, f.x25519_key);
        }
        let mut out = Vec::with_capacity(2 + list.len());
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        out.extend_from_slice(&list);
        out
    }
}

/// Returns the cached Chrome 158 QUIC ClientHello [`Template`].
pub fn chrome_quic_template() -> &'static Template {
    static TMPL: OnceLock<Template> = OnceLock::new();
    TMPL.get_or_init(|| {
        let raw = decode_hex(CHROME_QUIC_CLIENTHELLO_158_HEX);
        Template::from_capture(&raw).expect("embedded Chrome 158 QUIC ClientHello must parse")
    })
}

/// Returns the cached Chrome 158 TCP/TLS ClientHello [`Template`].
pub fn chrome_tls_template() -> &'static Template {
    static TMPL: OnceLock<Template> = OnceLock::new();
    TMPL.get_or_init(|| {
        let raw = decode_hex(CHROME_TLS_CLIENTHELLO_158_HEX);
        Template::from_capture(&raw).expect("embedded Chrome 158 TLS ClientHello must parse")
    })
}

/// Builds a Chrome 158-shaped `quic_transport_parameters` extension body.
pub fn chrome_transport_params() -> Vec<u8> {
    const FIXED_PARAMS: &[(u64, &[u8])] = &[
        (0x01, &[0x80, 0x00, 0x75, 0x30]), // max_idle_timeout: 30s
        (0x03, &[0x45, 0xc0]),             // max_udp_payload_size: 1472
        (0x04, &[0x80, 0xf0, 0x00, 0x00]), // initial_max_data: 15 MiB
        (0x05, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_local
        (0x06, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_remote
        (0x07, &[0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_uni
        (0x08, &[0x40, 0x64]),             // initial_max_streams_bidi: 100
        (0x09, &[0x40, 0x67]),             // initial_max_streams_uni: 103
        (0x0f, &[]),                       // initial_source_connection_id: empty
        (0x20, &[0x80, 0x01, 0x00, 0x00]), // max_datagram_frame_size: 65536
        (0x3128, b"ORIG"),                 // google_connection_options
    ];
    let mut params: Vec<(u64, Vec<u8>)> = FIXED_PARAMS
        .iter()
        .map(|(id, val)| (*id, val.to_vec()))
        .collect();

    // version_information (0x11): version 1 plus a GREASE version in random order.
    let grease = 0x0a0a_0a0au32 | (OsRng.next_u32() & 0xf0f0_f0f0);
    let mut vi = Vec::with_capacity(12);
    vi.extend_from_slice(&1u32.to_be_bytes());
    if (OsRng.next_u32() & 1) == 0 {
        vi.extend_from_slice(&1u32.to_be_bytes());
        vi.extend_from_slice(&grease.to_be_bytes());
    } else {
        vi.extend_from_slice(&grease.to_be_bytes());
        vi.extend_from_slice(&1u32.to_be_bytes());
    }
    params.push((0x11, vi));

    // One reserved GREASE transport parameter id = 31 * N + 27 (RFC 9000 §18.1).
    const MAX_N: u64 = ((1u64 << 62) - 1 - 27) / 31;
    let id = 31 * (OsRng.next_u64() % (MAX_N + 1)) + 27;
    let val_len = (OsRng.next_u32() % 16) as usize;
    let mut val = vec![0u8; val_len];
    OsRng.fill_bytes(&mut val);
    params.push((id, val));

    params.shuffle(&mut OsRng);

    let mut out = Vec::with_capacity(96);
    for (pid, pval) in params {
        append_varint(&mut out, pid, 0);
        append_varint(&mut out, pval.len() as u64, 0);
        out.extend_from_slice(&pval);
    }
    out
}

/// Builds a Chrome 158 TLS 1.3 QUIC ClientHello with distinct X25519 keys (`one_key = false`).
pub fn build_client_hello(
    server_name: &str,
    kem_key: &[u8],
    x25519: &[u8; 32],
    ech_payload: &[u8],
    quic_params: &[u8],
) -> Result<Vec<u8>> {
    build_quic_client_hello(
        server_name,
        kem_key,
        x25519,
        ech_payload,
        quic_params,
        false,
        None,
    )
}

/// Builds a Chrome 158 TLS 1.3 QUIC ClientHello, parameterizing `one_key` (for <= 312.25
/// compatibility) and an optional resumption `ticket` (`early = ticket.is_some()`).
pub fn build_quic_client_hello(
    server_name: &str,
    kem_key: &[u8],
    x25519: &[u8; 32],
    ech_payload: &[u8],
    quic_params: &[u8],
    one_key: bool,
    ticket: Option<&[u8]>,
) -> Result<Vec<u8>> {
    ensure!(
        kem_key.len() == HYBRID_KEM_KEY_SIZE,
        "mimic: kem_key length must be {HYBRID_KEM_KEY_SIZE}"
    );
    ensure!(
        is_ech_payload_len(ech_payload.len()),
        "mimic: invalid ECH payload length {}",
        ech_payload.len()
    );
    let (alone, enc) = draw_x25519_shares(x25519, one_key);
    let mut random = [0u8; 32];
    let mut cfg = [0u8; 1];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut cfg);

    let mut hybrid_key = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
    hybrid_key.extend_from_slice(kem_key);
    hybrid_key.extend_from_slice(x25519);
    let ech = ech_body(cfg[0], &enc, ech_payload);

    chrome_quic_template().build(&Fill {
        random,
        session_id: &[],
        server_name,
        hybrid_key: &hybrid_key,
        x25519_key: &alone,
        quic_params,
        ech_body: &ech,
        ticket,
        early: ticket.is_some(),
    })
}

/// Builds a Chrome 158 TLS 1.3 over TCP ClientHello handshake message (32-byte `session_id`,
/// freshly drawn RFC 8701 GREASE values, no `quic_transport_parameters`).
pub fn build_tls_client_hello(
    server_name: &str,
    kem_key: &[u8],
    x25519: &[u8; 32],
    ech_payload: &[u8],
    one_key: bool,
    returns: bool,
) -> Result<Vec<u8>> {
    ensure!(
        kem_key.len() == HYBRID_KEM_KEY_SIZE,
        "mimic: kem_key length must be {HYBRID_KEM_KEY_SIZE}"
    );
    ensure!(
        is_ech_payload_len(ech_payload.len()),
        "mimic: invalid ECH payload length {}",
        ech_payload.len()
    );
    let (alone, enc) = draw_x25519_shares(x25519, one_key);
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut cfg = [0u8; 1];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);
    OsRng.fill_bytes(&mut cfg);

    let ticket_buf = if returns {
        let (mut n, more) = given_before(server_name);
        if more > 0 {
            n -= 23;
        }
        let mut t = vec![0u8; n];
        OsRng.fill_bytes(&mut t);
        Some(t)
    } else {
        None
    };

    let mut hybrid_key = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
    hybrid_key.extend_from_slice(kem_key);
    hybrid_key.extend_from_slice(x25519);
    let ech = ech_body(cfg[0], &enc, ech_payload);

    chrome_tls_template().build(&Fill {
        random,
        session_id: &session_id,
        server_name,
        hybrid_key: &hybrid_key,
        x25519_key: &alone,
        quic_params: &[],
        ech_body: &ech,
        ticket: ticket_buf.as_deref(),
        early: false,
    })
}

/// Parsed TLS 1.3 ServerHello handshake message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedServerHello {
    fn extension(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.as_slice())
    }

    pub fn selected_version(&self) -> Option<u16> {
        let d = self.extension(EXT_SUPPORTED_VERSIONS)?;
        if d.len() != 2 {
            return None;
        }
        Some(u16::from_be_bytes([d[0], d[1]]))
    }

    pub fn server_key_share(&self) -> Option<(u16, &[u8])> {
        let d = self.extension(EXT_KEY_SHARE)?;
        if d.len() < 4 {
            return None;
        }
        let group = u16::from_be_bytes([d[0], d[1]]);
        let len = usize::from(u16::from_be_bytes([d[2], d[3]]));
        if len != d.len() - 4 {
            return None;
        }
        Some((group, &d[4..]))
    }

    /// Extracts `(kem_cipher, x25519)` if the ServerHello selects `X25519MLKEM768`.
    pub fn hybrid_share(&self) -> Option<(Vec<u8>, [u8; 32])> {
        let (group, key) = self.server_key_share()?;
        if group != GROUP_X25519_MLKEM768 || key.len() != HYBRID_SERVER_SHARE_LEN {
            return None;
        }
        let kem_cipher = key[..HYBRID_KEM_CIPHER_SIZE].to_vec();
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&key[HYBRID_KEM_CIPHER_SIZE..]);
        Some((kem_cipher, x25519))
    }

    pub(crate) fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(1200);
        body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&self.suite.to_be_bytes());
        body.push(0); // legacy_compression_method

        let mut exts = Vec::with_capacity(1140);
        for (typ, data) in &self.extensions {
            exts.extend_from_slice(&typ.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let len = body.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push(2);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
        out.extend_from_slice(&body);
        out
    }
}

pub fn is_tls13_suite(s: u16) -> bool {
    matches!(
        s,
        SUITE_AES_128_GCM_SHA256 | SUITE_AES_256_GCM_SHA384 | SUITE_CHACHA20_POLY1305_SHA256
    )
}

/// Picks the preferred TLS 1.3 cipher suite offered by the client.
pub fn choose_suite(offered: &[u16]) -> Option<u16> {
    [
        SUITE_AES_128_GCM_SHA256,
        SUITE_AES_256_GCM_SHA384,
        SUITE_CHACHA20_POLY1305_SHA256,
    ]
    .into_iter()
    .find(|s| offered.contains(s))
}

/// Builds a TLS 1.3 ServerHello carrying the `X25519MLKEM768` key share (`kem_cipher || x25519`).
pub fn build_server_hello(
    session_id: &[u8],
    suite: u16,
    kem_cipher: &[u8],
    x25519: &[u8; 32],
) -> Result<Vec<u8>> {
    build_server_hello_with_ticket(session_id, suite, kem_cipher, x25519, false)
}

/// Builds a TLS 1.3 ServerHello, optionally echoing `pre_shared_key` index `0` (`ticket = true`).
pub fn build_server_hello_with_ticket(
    session_id: &[u8],
    suite: u16,
    kem_cipher: &[u8],
    x25519: &[u8; 32],
    ticket: bool,
) -> Result<Vec<u8>> {
    ensure!(
        is_tls13_suite(suite),
        "mimic: unsupported TLS 1.3 suite {suite:#06x}"
    );
    ensure!(
        kem_cipher.len() == HYBRID_KEM_CIPHER_SIZE,
        "mimic: kem_cipher length must be {HYBRID_KEM_CIPHER_SIZE}"
    );
    let mut random = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut random);
        if random != HRR_RANDOM
            && &random[24..] != DOWNGRADE_TLS12
            && &random[24..] != DOWNGRADE_TLS11
        {
            break;
        }
    }
    let kx_len = HYBRID_SERVER_SHARE_LEN;
    let mut ks_data = Vec::with_capacity(4 + kx_len);
    ks_data.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks_data.extend_from_slice(&(kx_len as u16).to_be_bytes());
    ks_data.extend_from_slice(kem_cipher);
    ks_data.extend_from_slice(x25519);

    let mut extensions = vec![
        (EXT_SUPPORTED_VERSIONS, VERSION_TLS13.to_be_bytes().to_vec()),
        (EXT_KEY_SHARE, ks_data),
    ];
    if ticket {
        extensions.push((EXT_PRE_SHARED_KEY, vec![0, 0]));
    }

    let sh = ParsedServerHello {
        random,
        session_id: session_id.to_vec(),
        suite,
        extensions,
    };
    Ok(sh.marshal())
}

/// Parses a TLS 1.3 ServerHello handshake message, returning `(parsed, bytes_consumed)`.
pub fn parse_server_hello(b: &[u8]) -> Result<(ParsedServerHello, usize)> {
    ensure!(b.len() >= 4 && b[0] == 2, "mimic: malformed ServerHello");
    let n = (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]);
    ensure!(n <= b.len() - 4, "mimic: truncated ServerHello");
    let mut r = Reader::new(&b[4..4 + n]);
    let ver = r.u16();
    let rnd = r.bytes(32);
    let session_id = r.vec8().to_vec();
    let suite = r.u16();
    let comp = r.u8();
    let exts_raw = r.vec16();
    ensure!(
        !r.bad && r.b.is_empty() && ver == LEGACY_VERSION && comp == 0,
        "mimic: malformed ServerHello body"
    );
    let mut random = [0u8; 32];
    random.copy_from_slice(rnd);
    if random == HRR_RANDOM {
        bail!("mimic: HelloRetryRequest is not supported");
    }
    let mut er = Reader::new(exts_raw);
    let mut extensions = Vec::new();
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16();
        ensure!(!er.bad, "mimic: malformed ServerHello extension");
        extensions.push((t, d.to_vec()));
    }
    Ok((
        ParsedServerHello {
            random,
            session_id,
            suite,
            extensions,
        },
        4 + n,
    ))
}

/// Validates a ServerHello against the ClientHello it answers (RFC 8446 §§4.1.3 & 4.2).
pub fn check_server_hello(ch: &ParsedClientHello, sh: &ParsedServerHello) -> Result<()> {
    ensure!(
        sh.session_id == ch.session_id,
        "mimic: ServerHello session id mismatch"
    );
    ensure!(
        &sh.random[24..] != DOWNGRADE_TLS12 && &sh.random[24..] != DOWNGRADE_TLS11,
        "mimic: ServerHello contains downgrade sentinel"
    );
    ensure!(
        ch.cipher_suites.contains(&sh.suite),
        "mimic: ServerHello selected unoffered suite"
    );
    ensure!(
        sh.selected_version() == Some(VERSION_TLS13),
        "mimic: ServerHello did not select TLS 1.3"
    );
    ensure!(
        ch.supported_versions().contains(&VERSION_TLS13),
        "mimic: ClientHello did not offer TLS 1.3"
    );
    let (group, key) = sh
        .server_key_share()
        .ok_or_else(|| anyhow::anyhow!("mimic: ServerHello missing key share"))?;
    ensure!(
        group == GROUP_X25519_MLKEM768 && key.len() == HYBRID_SERVER_SHARE_LEN,
        "mimic: ServerHello key share is not X25519MLKEM768"
    );
    ensure!(
        ch.key_shares().iter().any(|(g, _)| *g == group),
        "mimic: ServerHello group was not offered"
    );
    let mut seen = Vec::with_capacity(sh.extensions.len());
    for (typ, _) in &sh.extensions {
        ensure!(
            !seen.contains(typ),
            "mimic: duplicate extension in ServerHello"
        );
        seen.push(*typ);
        ensure!(
            ch.extension(*typ).is_some(),
            "mimic: ServerHello carries extension not offered by ClientHello"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_ech_enc(b: &[u8]) -> Vec<u8> {
        let mut r = Reader::new(b);
        assert_eq!(r.u8(), 0);
        let _kdf = r.u16();
        let _aead = r.u16();
        let _cfg = r.u8();
        r.vec16().to_vec()
    }

    #[test]
    fn clienthello_round_trip_two_keys_and_one_key_compat() {
        let kem_key = vec![0x33u8; HYBRID_KEM_KEY_SIZE];
        let x25519 = [0x44u8; 32];
        let params = chrome_transport_params();

        for len in ECH_PAYLOAD_LENS {
            let ech_payload = vec![0x55u8; len];

            // Default 313 browser mode: two distinct X25519 keys, valid Curve25519 ECH enc key.
            let raw_two = build_quic_client_hello(
                "cdn.example.com",
                &kem_key,
                &x25519,
                &ech_payload,
                &params,
                false,
                None,
            )
            .unwrap();
            let (ch_two, consumed) = parse_client_hello(&raw_two).unwrap();
            assert_eq!(consumed, raw_two.len());
            assert_eq!(ch_two.server_name(), "cdn.example.com");
            let shares = ch_two.key_shares();
            let hybrid = shares
                .iter()
                .find(|(g, _)| *g == GROUP_X25519_MLKEM768)
                .unwrap()
                .1;
            let alone = shares.iter().find(|(g, _)| *g == GROUP_X25519).unwrap().1;
            assert_eq!(&hybrid[HYBRID_KEM_KEY_SIZE..], &x25519);
            assert_ne!(alone, &x25519);

            let enc = extract_ech_enc(ch_two.extension(EXT_ENCRYPTED_CLIENT_HELLO).unwrap());
            assert_eq!(enc.len(), 32);
            assert_eq!(enc[31] & 0x80, 0);

            let (px, pk, pe, sni) = parse_client_hello_fields(&raw_two).unwrap();
            assert_eq!(px, x25519);
            assert_eq!(pk, kem_key);
            assert_eq!(pe, ech_payload);
            assert_eq!(sni, "cdn.example.com");

            // 310/312 compat mode (`one_key = true`): standalone share repeats hybrid X25519.
            let raw_one = build_quic_client_hello(
                "cdn.example.com",
                &kem_key,
                &x25519,
                &ech_payload,
                &params,
                true,
                None,
            )
            .unwrap();
            let (ch_one, _) = parse_client_hello(&raw_one).unwrap();
            let shares_one = ch_one.key_shares();
            let alone_one = shares_one
                .iter()
                .find(|(g, _)| *g == GROUP_X25519)
                .unwrap()
                .1;
            assert_eq!(alone_one, &x25519);
            let (px1, _, _, _) = parse_client_hello_fields(&raw_one).unwrap();
            assert_eq!(px1, x25519);
        }
    }

    #[test]
    fn tls_clienthello_template_grease_and_ticket() {
        let kem_key = vec![0x21u8; HYBRID_KEM_KEY_SIZE];
        let x25519 = [0x42u8; 32];
        let ech_payload = vec![0x63u8; ECH_PAYLOAD_LENS[2]];

        let raw = build_tls_client_hello(
            "www.google.com",
            &kem_key,
            &x25519,
            &ech_payload,
            false,
            true,
        )
        .unwrap();
        let (ch, consumed) = parse_client_hello(&raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(ch.session_id.len(), 32);
        assert!(ch.extension(EXT_QUIC_TRANSPORT_PARAMS).is_none());
        assert!(is_grease(ch.extensions[0].0));
        // With ticket offered (`returns = true`), pre_shared_key is last and pinned GREASE is second-to-last.
        assert_eq!(ch.extensions.last().unwrap().0, EXT_PRE_SHARED_KEY);
        assert!(is_grease(ch.extensions[ch.extensions.len() - 2].0));
        assert_ne!(ch.extensions[0].0, ch.extensions[ch.extensions.len() - 2].0);
        let shares = ch.key_shares();
        assert!(is_grease(shares[0].0));

        let suite = choose_suite(&ch.cipher_suites).unwrap();
        let kem_cipher = vec![0x77u8; HYBRID_KEM_CIPHER_SIZE];
        let x_s = [0x88u8; 32];
        let sh_raw =
            build_server_hello_with_ticket(&ch.session_id, suite, &kem_cipher, &x_s, true).unwrap();
        let (sh, _) = parse_server_hello(&sh_raw).unwrap();
        check_server_hello(&ch, &sh).unwrap();
    }

    #[test]
    fn serverhello_round_trip_and_check() {
        let kem_key = vec![0x11u8; HYBRID_KEM_KEY_SIZE];
        let x_c = [0x22u8; 32];
        let ech_payload = vec![0x33u8; ECH_PAYLOAD_LENS[1]];
        let ch_raw = build_client_hello(
            "example.org",
            &kem_key,
            &x_c,
            &ech_payload,
            &chrome_transport_params(),
        )
        .unwrap();
        let (ch, _) = parse_client_hello(&ch_raw).unwrap();

        let suite = choose_suite(&ch.cipher_suites).unwrap();
        let kem_cipher = vec![0x77u8; HYBRID_KEM_CIPHER_SIZE];
        let x_s = [0x88u8; 32];
        let sh_raw = build_server_hello(&ch.session_id, suite, &kem_cipher, &x_s).unwrap();
        let (sh, consumed) = parse_server_hello(&sh_raw).unwrap();
        assert_eq!(consumed, sh_raw.len());
        check_server_hello(&ch, &sh).unwrap();

        let (pc, px) = sh.hybrid_share().unwrap();
        assert_eq!(pc, kem_cipher);
        assert_eq!(px, x_s);
    }
}
