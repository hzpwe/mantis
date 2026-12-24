//! Diversified ML-KEM-1024 (StealthKEM) from Anthropic note 000012-pq-zcash.
//! https://github.com/anthropics/crypto-notes/tree/main/notes/000012-pq-zcash
//!
//! Byte-for-byte port of `scheme.txt` / `reference.py`:
//! addresses `d (16) || g (32) || b (1,536)` = 1,584 B,
//! ciphertexts `u (1,408) || v (160) || x (16)` = 1,584 B.

use sha3::digest::core_api::CoreWrapper;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::CShake256Core;
use std::sync::OnceLock;

use crate::stealth_tables::{N1, N2, W1, W2};

pub const ADDR_BYTES: usize = 1584;
pub const CT_BYTES: usize = 1584;
pub const DK_BYTES: usize = 32;
pub const D_BYTES: usize = 16;
pub const G_BYTES: usize = 32;
pub const EK_BYTES: usize = 1536;
pub const MU_BYTES: usize = 32;
pub const AD_BYTES: usize = 32;
pub const KEY_BYTES: usize = 32;

const N: usize = 256;
const Q: u64 = 1u64 << 32;
const NET: &[u8] = b"dk test";
const SCHEME: &[u8] = include_bytes!("../testdata/scheme.txt");

struct Params {
    id: [u8; 32],
    tu: [u32; 1024],
    tv: [u32; 256],
}

fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| {
        let tb = table_bytes();
        let tab = cshake_raw(&tb, &[NET, b"/H/dk.tab"].concat(), 32);
        let mut id_in = tab;
        id_in.extend_from_slice(SCHEME);
        let id_v = cshake_raw(&id_in, &[NET, b"/H/dk.id"].concat(), 32);
        let mut id = [0u8; 32];
        id.copy_from_slice(&id_v);

        let t = o_with_id(b"T", b"", 5120, &id);
        let words = u32s(&t);
        let mut tu = [0u32; 1024];
        let mut tv = [0u32; 256];
        for i in 0..1024 {
            tu[i] = words[i] % (1 << 21);
        }
        for i in 0..256 {
            tv[i] = words[1024 + i] % (1 << 27);
        }
        Params { id, tu, tv }
    })
}

fn table_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    for x in N1.iter().chain(W1.iter()) {
        out.extend_from_slice(&x.to_le_bytes());
    }
    // reference packs C2 as three little-endian u64 limbs of the 189-bit value
    let pack_c2 = |xs: &[[u64; 3]], out: &mut Vec<u8>| {
        for limb in xs {
            out.extend_from_slice(&limb[0].to_le_bytes());
            out.extend_from_slice(&limb[1].to_le_bytes());
            out.extend_from_slice(&limb[2].to_le_bytes());
        }
    };
    pack_c2(&N2, &mut out); // unused leftover; ordered rebuild below is authoritative
    // N1 then W1 were packed together above; rebuild in the reference order:
    // C1_N || C2_N || C1_W || C2_W
    let mut ordered = Vec::new();
    for x in N1 {
        ordered.extend_from_slice(&x.to_le_bytes());
    }
    pack_c2(&N2, &mut ordered);
    for x in W1 {
        ordered.extend_from_slice(&x.to_le_bytes());
    }
    pack_c2(&W2, &mut ordered);
    ordered
}

fn cshake_raw(x: &[u8], s: &[u8], n: usize) -> Vec<u8> {
    let mut h = CoreWrapper::from_core(CShake256Core::new(s));
    h.update(x);
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

fn o_with_id(tag: &[u8], x: &[u8], n: usize, id: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(NET.len() + 3 + tag.len() + 1 + 32);
    s.extend_from_slice(NET);
    s.extend_from_slice(b"/K/");
    s.extend_from_slice(tag);
    s.push(b'/');
    s.extend_from_slice(id);
    cshake_raw(x, &s, n)
}

fn o(tag: &[u8], x: &[u8], n: usize) -> Vec<u8> {
    o_with_id(tag, x, n, &params().id)
}

fn o8(tag: &[u8], x: &[u8], n: usize) -> Vec<u8> {
    let chunk = n / 8;
    let mut streams = Vec::with_capacity(8);
    for i in 0..8u8 {
        let mut xi = x.to_vec();
        xi.push(i);
        streams.push(o(tag, &xi, chunk));
    }
    let words = n / 64;
    let mut out = Vec::with_capacity(n);
    for w in 0..words {
        for i in 0..8 {
            out.extend_from_slice(&streams[i][8 * w..8 * w + 8]);
        }
    }
    out
}

fn u32s(b: &[u8]) -> Vec<u32> {
    b.chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

fn u64s(b: &[u8]) -> Vec<u64> {
    b.chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

fn bisect_right_u32(tab: &[u32], x: u32) -> usize {
    let mut lo = 0usize;
    let mut hi = tab.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if x < tab[mid] {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

fn cmp_limbs(a: &[u64; 3], b: &[u64; 3]) -> std::cmp::Ordering {
    // limbs are stored high, mid, low
    for i in 0..3 {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn bisect_right_limbs(tab: &[[u64; 3]], x: &[u64; 3]) -> usize {
    let mut lo = 0usize;
    let mut hi = tab.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if cmp_limbs(x, &tab[mid]) == std::cmp::Ordering::Less {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

fn chi(v: u32, l: usize, w: &[u8]) -> Vec<i32> {
    assert_eq!(w.len(), 4 * l + 384);
    let (c1, c2): (&[u32], &[[u64; 3]]) = if v == 16 { (&N1, &N2) } else { (&W1, &W2) };
    let x = u32s(&w[..4 * l]);
    let y = u64s(&w[4 * l..]);
    let mut f = [0usize; 16];
    for j in 0..16 {
        let yj = [y[j] >> 1, y[16 + j] >> 1, y[32 + j] >> 1];
        f[j] = bisect_right_limbs(c2, &yj);
    }
    let mut m: Vec<usize> = x.iter().map(|z| bisect_right_u32(c1, z >> 1)).collect();
    let mut escapes: Vec<usize> = (0..l).filter(|&i| m[i] == c1.len()).collect();
    escapes.sort_by_key(|&i| (i % 16, i));
    for (j, i) in escapes.into_iter().enumerate() {
        m[i] = if j < 16 { f[j] } else { 0 };
    }
    (0..l)
        .map(|i| {
            let mag = m[i] as i32;
            if x[i] & 1 == 1 {
                -mag
            } else {
                mag
            }
        })
        .collect()
}

fn wide(l: usize, w: &[u8]) -> Vec<i32> {
    let z = chi(2048, 4 * l, w);
    (0..l)
        .map(|i| z[i] + 16 * z[l + i] + 256 * z[2 * l + i] + 4096 * z[3 * l + i])
        .collect()
}

fn mul(a: &[u32; N], b: &[u32; N]) -> [u32; N] {
    let mut c = [0u128; 512];
    for i in 0..N {
        let ai = a[i] as u128;
        for j in 0..N {
            c[i + j] += ai * (b[j] as u128);
        }
    }
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = c[i].wrapping_sub(c[i + N]) as u32;
    }
    out
}

fn dotp(a: &[[u32; N]; 4], b: &[[u32; N]; 4]) -> [u32; N] {
    let mut acc = [0u32; N];
    for k in 0..4 {
        let p = mul(&a[k], &b[k]);
        for i in 0..N {
            acc[i] = acc[i].wrapping_add(p[i]);
        }
    }
    acc
}

fn ent(list: &[u32]) -> [[u32; N]; 4] {
    let mut e = [[0u32; N]; 4];
    for j in 0..4 {
        for i in 0..N {
            e[j][i] = list[4 * i + j];
        }
    }
    e
}

fn lst(e: &[[u32; N]; 4]) -> Vec<u32> {
    let mut out = vec![0u32; 1024];
    for i in 0..1024 {
        out[i] = e[i % 4][i / 4];
    }
    out
}

fn rd(bits: u32, y: &[u32], t: &[u32]) -> Vec<u32> {
    y.iter()
        .zip(t.iter())
        .map(|(&a, &b)| a.wrapping_add(b) >> (32 - bits))
        .collect()
}

fn lf(bits: u32, b: &[u32], t: &[u32]) -> Vec<u32> {
    b.iter()
        .zip(t.iter())
        .map(|(&x, &y)| {
            (x << (32 - bits))
                .wrapping_add(1u32 << (31 - bits))
                .wrapping_sub(y)
        })
        .collect()
}

fn pack(bits: u32, a: &[u32]) -> Vec<u8> {
    let total_bits = bits as usize * a.len();
    let mut out = vec![0u8; total_bits / 8];
    let mut acc: u128 = 0;
    let mut nbits = 0u32;
    let mut oi = 0usize;
    for &x in a {
        acc |= (x as u128) << nbits;
        nbits += bits;
        while nbits >= 8 {
            out[oi] = (acc & 0xff) as u8;
            acc >>= 8;
            nbits -= 8;
            oi += 1;
        }
    }
    out
}

fn unpack(bits: u32, b: &[u8]) -> Vec<u32> {
    let n = 8 * b.len() / bits as usize;
    let mut out = vec![0u32; n];
    let mask = (1u32 << bits) - 1;
    let mut acc: u128 = 0;
    let mut nbits = 0u32;
    let mut bi = 0usize;
    for i in 0..n {
        while nbits < bits {
            acc |= (b[bi] as u128) << nbits;
            nbits += 8;
            bi += 1;
        }
        out[i] = (acc as u32) & mask;
        acc >>= bits;
        nbits -= bits;
    }
    out
}

fn add_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x.wrapping_add(y)).collect()
}

fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

fn key_s(dk: &[u8; 32]) -> Vec<i32> {
    chi(16, 1024, &o8(b"S", dk, 4480))
}

fn expand_x(name: &[u8]) -> ([[[u32; N]; 4]; 4], [[u32; N]; 4], [u32; 1024]) {
    let w = u32s(&o8(b"X", name, 20480));
    let mut a = [[[0u32; N]; 4]; 4];
    for j in 0..4 {
        for k in 0..4 {
            for i in 0..N {
                a[j][k][i] = w[16 * i + 4 * j + k];
            }
        }
    }
    let mut t_list = [0u32; 1024];
    for i in 0..1024 {
        t_list[i] = w[4096 + i] % (1 << 20);
    }
    let t = ent(&t_list);
    (a, t, t_list)
}

fn i32_to_u32_mod(v: i32) -> u32 {
    v as u32
}

pub fn addr(dk: &[u8; 32], d: &[u8; 16]) -> [u8; ADDR_BYTES] {
    let mut name_in = Vec::with_capacity(48);
    name_in.extend_from_slice(dk);
    name_in.extend_from_slice(d);
    let g = o(b"sg", &name_in, 32);
    let mut name = Vec::with_capacity(48);
    name.extend_from_slice(d);
    name.extend_from_slice(&g);
    let (a_mat, t, _) = expand_x(&name);
    let s_list = key_s(dk);
    let s_u: Vec<u32> = s_list.iter().map(|&v| i32_to_u32_mod(v)).collect();
    let s = ent(&s_u);

    let mut as_rows = [[0u32; N]; 4];
    for j in 0..4 {
        as_rows[j] = dotp(&a_mat[j], &s);
    }
    let mut e_in = Vec::with_capacity(80);
    e_in.extend_from_slice(dk);
    e_in.extend_from_slice(&name);
    let e = wide(1024, &o8(b"E", &e_in, 16768));
    let e_u: Vec<u32> = e.iter().map(|&v| i32_to_u32_mod(v)).collect();
    let summed = add_u32(&lst(&as_rows), &e_u);
    let t_list = lst(&t);
    let b = rd(12, &summed, &t_list);
    let ek = pack(12, &b);

    let mut out = [0u8; ADDR_BYTES];
    out[..16].copy_from_slice(d);
    out[16..48].copy_from_slice(&g);
    out[48..].copy_from_slice(&ek);
    out
}

fn code(mu: &[u8; 32]) -> Vec<u32> {
    let bits = unpack(1, mu);
    let mut w = vec![bits[0]; 4];
    let mut p = 1usize;
    for &n in &[4usize, 8, 16, 32, 64, 128] {
        let mut g = bits[p..p + n - 1].to_vec();
        let xor = g.iter().fold(0u32, |a, &b| a ^ b);
        g.push(xor);
        let mut nw = Vec::with_capacity(2 * n);
        for i in 0..n {
            nw.push(w[i] ^ g[i]);
        }
        nw.extend_from_slice(&g);
        w = nw;
        p += n - 1;
    }
    w
}

pub fn enc(addr_bytes: &[u8], mu: &[u8; 32], ad: &[u8; 32], cx: Option<&[u8]>) -> Option<([u8; CT_BYTES], [u8; 32])> {
    if addr_bytes.len() != ADDR_BYTES {
        return None;
    }
    // Bits 247..255 of the little-endian seed must be zero.
    if (mu[30] & 0x80) != 0 || mu[31] != 0 {
        return None;
    }

    let (a_mat, t, _) = expand_x(&addr_bytes[..48]);
    let h = o(b"Hb", &addr_bytes[48..], 32);
    let mut p = Vec::with_capacity(144);
    p.extend_from_slice(mu);
    p.extend_from_slice(ad);
    p.extend_from_slice(&addr_bytes[..48]);
    p.extend_from_slice(&h);
    let gbytes = o8(b"Gc", &p, 25344);
    let r_list = chi(16, 1024, &gbytes[..4480]);
    let r_u: Vec<u32> = r_list.iter().map(|&v| i32_to_u32_mod(v)).collect();
    let r = ent(&r_u);
    let e = wide(1280, &gbytes[4480..]);
    let e_u: Vec<u32> = e.iter().map(|&v| i32_to_u32_mod(v)).collect();

    // u_k = Rd_11(sum_j r_j A[j][k] + e1_k)
    let mut u_ent = [[0u32; N]; 4];
    for k in 0..4 {
        let mut col = [[0u32; N]; 4];
        for j in 0..4 {
            col[j] = a_mat[j][k];
        }
        u_ent[k] = dotp(&r, &col);
    }
    let u_sum = add_u32(&lst(&u_ent), &e_u[..1024]);
    let u = rd(11, &u_sum, &params().tu);

    let b = unpack(12, &addr_bytes[48..]);
    let b_ent = ent(&b);
    let mut lifted = [[0u32; N]; 4];
    for j in 0..4 {
        let lfj = lf(12, &b_ent[j], &t[j]);
        lifted[j].copy_from_slice(&lfj);
    }
    let vb = dotp(&r, &lifted);
    let v_sum = add_u32(&vb, &e_u[1024..]);
    let mut v = rd(5, &v_sum, &params().tv);
    let cw = code(mu);
    for i in 0..256 {
        v[i] = (v[i] + 16 * cw[i]) % 32;
    }
    let mask = o(b"M", &[mu.as_slice(), ad.as_slice()].concat(), 16);
    let x = xor_bytes(&addr_bytes[..16], &mask);

    let mut ct = [0u8; CT_BYTES];
    let pu = pack(11, &u);
    let pv = pack(5, &v);
    ct[..1408].copy_from_slice(&pu);
    ct[1408..1568].copy_from_slice(&pv);
    ct[1568..].copy_from_slice(&x);

    let mut k_in = p;
    if let Some(c) = cx {
        k_in.extend_from_slice(c);
    }
    let k = o(b"K", &k_in, 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&k);
    Some((ct, key))
}

fn decode(l0: &[i32; 256]) -> [u8; 32] {
    let mut levels: Vec<Vec<i32>> = vec![Vec::new(); 257];
    levels[256] = l0.to_vec();
    for &n in &[128usize, 64, 32, 16, 8, 4] {
        let prev = &levels[2 * n];
        let mut cur = vec![0i32; n];
        for i in 0..n {
            let a = prev[i];
            let b = prev[n + i];
            let mag = a.abs().min(b.abs());
            cur[i] = if (a < 0) != (b < 0) { -mag } else { mag };
        }
        levels[n] = cur;
    }
    let sum4: i32 = levels[4].iter().sum();
    let mut bits = vec![if sum4 < 0 { 1u32 } else { 0u32 }];
    let mut w = vec![bits[0]; 4];
    for &n in &[4usize, 8, 16, 32, 64, 128] {
        let prev = &levels[2 * n];
        let mut y = vec![0i32; n];
        let mut g = vec![0u32; n];
        for i in 0..n {
            let sign = if w[i] == 1 { -1 } else { 1 };
            y[i] = prev[n + i] + sign * prev[i];
            g[i] = if y[i] < 0 { 1 } else { 0 };
        }
        if g.iter().sum::<u32>() % 2 == 1 {
            let mut best = 0usize;
            for i in 1..n {
                if (y[i].abs(), i) < (y[best].abs(), best) {
                    best = i;
                }
            }
            g[best] ^= 1;
        }
        bits.extend_from_slice(&g[..n - 1]);
        let mut nw = Vec::with_capacity(2 * n);
        for i in 0..n {
            nw.push(w[i] ^ g[i]);
        }
        nw.extend_from_slice(&g);
        w = nw;
    }
    bits.extend(std::iter::repeat(0u32).take(9));
    let packed = pack(1, &bits);
    let mut mu = [0u8; 32];
    mu.copy_from_slice(&packed);
    mu
}

pub struct DecOut {
    pub ok: bool,
    pub d: [u8; 16],
    pub mu: [u8; 32],
    pub key: [u8; 32],
}

pub fn dec(dk: &[u8; 32], ct: &[u8], ad: &[u8; 32], cx: Option<&[u8]>) -> DecOut {
    let fail = DecOut {
        ok: false,
        d: [0u8; 16],
        mu: [0u8; 32],
        key: [0u8; 32],
    };
    if ct.len() != CT_BYTES {
        return fail;
    }
    let u = unpack(11, &ct[..1408]);
    let v = unpack(5, &ct[1408..1568]);
    let lifted_u = ent(&lf(11, &u, &params().tu));
    let s_list = key_s(dk);
    let s_u: Vec<u32> = s_list.iter().map(|&val| i32_to_u32_mod(val)).collect();
    let s = ent(&s_u);
    let us = dotp(&lifted_u, &s);
    let lv = lf(5, &v, &params().tv);
    let mut l0 = [0i32; 256];
    for i in 0..256 {
        // z = Lf(v) - u·s, centered on zero in [-2^31, 2^31)
        let diff = lv[i].wrapping_sub(us[i]);
        let centered = diff as i32;
        l0[i] = ((1i32 << 30) - centered.abs()) >> 10;
    }
    let mu = decode(&l0);
    let mask = o(b"M", &[mu.as_slice(), ad.as_slice()].concat(), 16);
    let d_vec = xor_bytes(&ct[1568..], &mask);
    let mut d = [0u8; 16];
    d.copy_from_slice(&d_vec);
    let a = addr(dk, &d);
    match enc(&a, &mu, ad, cx) {
        Some((c2, key)) if c2.as_slice() == ct => DecOut {
            ok: true,
            d,
            mu,
            key,
        },
        _ => fail,
    }
}

pub fn keygen() -> [u8; 32] {
    let mut dk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut dk);
    dk
}

pub fn random_d() -> [u8; 16] {
    let mut d = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut d);
    d
}

pub fn random_mu() -> [u8; 32] {
    let mut mu = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut mu);
    mu[30] &= 0x7f;
    mu[31] = 0;
    mu
}

pub fn param_id() -> [u8; 32] {
    params().id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn official_parameter_id_matches_reference() {
        assert_eq!(
            hex(&param_id()),
            "11ec18d26b07c8e4172cbccb6b471b49202a27aace0e4e758750d8c77fd63c15"
        );
        assert_eq!(params().tu[0], 1324605);
        assert_eq!(params().tu[1023], 650946);
        assert_eq!(params().tv[0], 88256958);
        assert_eq!(params().tv[255], 71978635);
    }

    #[test]
    fn address_and_ciphertext_are_exactly_1584_bytes() {
        let dk = keygen();
        let d = random_d();
        let a = addr(&dk, &d);
        assert_eq!(a.len(), 1584);
        let mu = random_mu();
        let ad = [7u8; 32];
        let (ct, k) = enc(&a, &mu, &ad, None).unwrap();
        assert_eq!(ct.len(), 1584);
        assert_eq!(k.len(), 32);
        let out = dec(&dk, &ct, &ad, None);
        assert!(out.ok);
        assert_eq!(out.d, d);
        assert_eq!(out.mu, mu);
        assert_eq!(out.key, k);
    }

    #[test]
    fn round_trip_across_multiple_diversifiers() {
        let dk = keygen();
        let ad = [9u8; 32];
        for i in 0..6u8 {
            let mut d = [0u8; 16];
            d[0] = i;
            d[15] = 0xa5 ^ i;
            let a = addr(&dk, &d);
            let mu = random_mu();
            let (ct, k) = enc(&a, &mu, &ad, None).unwrap();
            let out = dec(&dk, &ct, &ad, None);
            assert!(out.ok, "diversifier {i}");
            assert_eq!(out.d, d);
            assert_eq!(out.key, k);
        }
    }

    #[test]
    fn minted_addresses_are_unlinkable_by_bytes() {
        let dk = keygen();
        let mut addrs = Vec::new();
        for i in 0..8u8 {
            let mut d = [0u8; 16];
            d[0] = i + 1;
            addrs.push(addr(&dk, &d));
        }
        for i in 0..addrs.len() {
            for j in i + 1..addrs.len() {
                assert_ne!(addrs[i], addrs[j]);
                let same = addrs[i]
                    .iter()
                    .zip(addrs[j].iter())
                    .filter(|(a, b)| a == b)
                    .count();
                // Independent 1584-byte strings share ~1/256 of bytes; stay well below 5%.
                assert!(same < 80, "byte overlap {same} too high");
            }
        }
    }

    #[test]
    fn wrong_key_is_rejected() {
        let dk = keygen();
        let other = keygen();
        let a = addr(&dk, &random_d());
        let mu = random_mu();
        let ad = [3u8; 32];
        let (ct, _) = enc(&a, &mu, &ad, None).unwrap();
        assert!(dec(&dk, &ct, &ad, None).ok);
        assert!(!dec(&other, &ct, &ad, None).ok);
        let mut bad = ct;
        bad[10] ^= 1;
        assert!(!dec(&dk, &bad, &ad, None).ok);
    }

    #[test]
    fn official_reference_vectors_round_trip() {
        let text = include_str!("../testdata/vectors.txt");
        let mut dk = [0u8; 32];
        let mut mu = [0u8; 32];
        let mut ad = [0u8; 32];
        let mut cx: Option<Vec<u8>> = None;
        let mut expect_addr = Vec::new();
        let mut expect_ct = Vec::new();
        let mut expect_k = Vec::new();
        let mut seen = 0usize;
        for line in text.lines() {
            let mut sp = line.splitn(2, ' ');
            let tag = sp.next().unwrap();
            let rest = sp.next().unwrap_or("");
            match tag {
                "dk" => dk.copy_from_slice(&unhex(rest)),
                "mu" => mu.copy_from_slice(&unhex(rest)),
                "ad" => ad.copy_from_slice(&unhex(rest)),
                "cx" => {
                    cx = if rest.is_empty() {
                        None
                    } else {
                        Some(unhex(rest))
                    }
                }
                "addr" => expect_addr = unhex(rest),
                "c" => expect_ct = unhex(rest),
                "K" => {
                    expect_k = unhex(rest);
                    let a = addr(&dk, dk_d_from_addr(&expect_addr));
                    assert_eq!(hex(&a), hex(&expect_addr), "addr vector {seen}");
                    let (ct, k) = enc(&a, &mu, &ad, cx.as_deref()).unwrap();
                    assert_eq!(hex(&ct), hex(&expect_ct), "ct vector {seen}");
                    assert_eq!(hex(&k), hex(&expect_k), "K vector {seen}");
                    let out = dec(&dk, &ct, &ad, cx.as_deref());
                    assert!(out.ok);
                    assert_eq!(out.mu, mu);
                    seen += 1;
                }
                _ => {}
            }
        }
        assert_eq!(seen, 4);
    }

    fn dk_d_from_addr(addr: &[u8]) -> &[u8; 16] {
        addr[..16].try_into().unwrap()
    }
}
