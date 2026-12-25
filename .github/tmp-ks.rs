use std::hint::black_box; use std::time::Instant;
use aes::cipher::{KeyIvInit, StreamCipher};
use blake2::{Blake2b, Digest, digest::consts::U32};
use aws_lc_rs::cipher::*;
use rand::RngCore;
fn bench(name:&str, len:usize, mut f: impl FnMut(&[u8;8], &mut [u8])) {
    let mut buf = vec![0x5au8; len]; let mut v=vec![];
    for _ in 0..11 { let n=100_000; let t=Instant::now();
        for i in 0..n { let s=(i as u64).to_le_bytes(); f(black_box(&s), black_box(&mut buf)); }
        v.push(t.elapsed().as_nanos() as f64/n as f64); }
    v.sort_by(|a,b|a.total_cmp(b));
    println!("{name:<22} {len:>5}B  median {:7.1} ns  min {:7.1}  max {:7.1}", v[5], v[0], v[10]);
}
fn xor(d:&mut[u8],k:&[u8;32]){ for c in d.chunks_mut(32){ for (a,b) in c.iter_mut().zip(k){*a^=b;} } }
fn main(){
    let key=[7u8;32];
    let ak=EncryptingKey::ctr(UnboundCipherKey::new(&AES_128,&key[..16]).unwrap()).unwrap();
    let soft=<aes::Aes128 as aes::cipher::KeyInit>::new_from_slice(&key[..16]).unwrap();
    for len in [48,1412]{
        bench("salamander(blake2b)",len,|s,b|{ let k:[u8;32]=Blake2b::<U32>::new().chain_update(b"password").chain_update(s).finalize().into(); xor(b,&k) });
        bench("aes128-ctr aws-lc",len,|s,b|{ let mut iv=[0u8;16]; iv[..8].copy_from_slice(s); ak.less_safe_encrypt(b, EncryptionContext::Iv128(iv.into())).unwrap(); });
        bench("aes128-ctr rustcrypto",len,|s,b|{ let mut iv=[0u8;16]; iv[..8].copy_from_slice(s); let mut c=aes::cipher::StreamCipherCoreWrapper::from_core(<ctr::CtrCore<&aes::Aes128,ctr::flavors::Ctr64BE> as aes::cipher::InnerIvInit>::inner_iv_init(&soft,(&iv).into())); c.apply_keystream(b); });
        bench("chacha8",len,|s,b|{ let mut iv=[0u8;12]; iv[..8].copy_from_slice(s); chacha20::ChaCha8::new((&key).into(),(&iv).into()).apply_keystream(b); });
        bench("memcpy only",len,|_,b|{ let mut t=[0u8;1500]; t[..b.len()].copy_from_slice(b); black_box(&t); });
    }
    bench("thread_rng salt",8,|_,b|rand::thread_rng().fill_bytes(b));
}
