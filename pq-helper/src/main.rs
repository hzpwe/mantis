use std::env;
use std::fs;
use std::io::{self, Read};
use std::time::Instant;

use fn_dsa::{
    sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, VerifyingKey, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use rand::rngs::OsRng;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use solana_pq_wire::{
    decode_falcon512_sig, decode_frame, encode_falcon512_sig, encode_frame, EpochKeyTable, KeyKind,
    FALCON512_PK_BYTES, FALCON512_SIG_BYTES,
};

mod stealth_tables;
mod stealthkem;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn json_str(buf: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let i = buf.find(&pat)?;
    let rest = &buf[i + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let body = &after[1..];
    let end = body.find('"')?;
    Some(body[..end].to_string())
}

fn json_str_array(buf: &str, key: &str) -> Vec<String> {
    let pat = format!("\"{}\"", key);
    let Some(i) = buf.find(&pat) else {
        return Vec::new();
    };
    let rest = &buf[i + pat.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let Some(rb) = rest[lb..].find(']') else {
        return Vec::new();
    };
    let inner = &rest[lb + 1..lb + rb];
    inner
        .split(',')
        .filter_map(|part| {
            let t = part.trim();
            if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
                Some(t[1..t.len() - 1].to_string())
            } else {
                None
            }
        })
        .collect()
}

fn read_stdin_hex() -> Result<Vec<u8>, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| e.to_string())?;
    from_hex(&buf)
}

fn parse_key_blob(blob: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if blob.len() < 4 {
        return Err("key blob too short".into());
    }
    let sk_len = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
    if blob.len() < 4 + sk_len {
        return Err("key blob truncated".into());
    }
    Ok((&blob[4..4 + sk_len], &blob[4 + sk_len..]))
}

fn do_sign(blob: &[u8], msg: &[u8]) {
    let (sk, vk) = parse_key_blob(blob).expect("invalid pq key blob");
    let t0 = Instant::now();
    let mut signer = Box::new(SigningKeyStandard::decode(sk).expect("invalid sk"));
    let mut sig = [0u8; FALCON512_SIG_BYTES];
    signer.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig);

    let wire_sig = encode_falcon512_sig(&sig);
    let mut table = EpochKeyTable::new(1, 64);
    let _ = table.intern(KeyKind::Falcon512, vk).unwrap();
    let interned_frame = encode_frame(&mut table, KeyKind::Falcon512, vk, &sig).unwrap();
    let sign_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{{\"algorithm\":\"FN-DSA-512 (Falcon-512) + solana-pq-wire\",\"raw_sig_bytes\":{},\"wire_sig_bytes\":{},\"interned_frame_bytes\":{},\"sign_ms\":{:.3},\"wire_sig_hex\":\"{}\"}}",
        FALCON512_SIG_BYTES,
        wire_sig.len(),
        interned_frame.len(),
        sign_ms,
        to_hex(&wire_sig)
    );
}

fn do_verify(blob: &[u8], msg: &[u8], wire_sig: &[u8]) {
    let (_sk, vk) = parse_key_blob(blob).expect("invalid pq key blob");
    let t0 = Instant::now();
    let valid = match decode_falcon512_sig(wire_sig) {
        Ok(raw_sig) => {
            let mut table = EpochKeyTable::new(1, 64);
            let _ = table.intern(KeyKind::Falcon512, vk).unwrap();
            let frame = encode_frame(&mut table, KeyKind::Falcon512, vk, &raw_sig).unwrap();
            match decode_frame(&table, &frame) {
                Ok(dec) if dec.pk.len() == FALCON512_PK_BYTES => {
                    let verifier = VerifyingKey512::decode(&dec.pk).expect("invalid vk");
                    verifier.verify(&dec.sig, &DOMAIN_NONE, &HASH_ID_RAW, msg)
                }
                _ => false,
            }
        }
        Err(_) => false,
    };
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{{\"valid\":{},\"verify_ms\":{:.3},\"wire_sig_bytes\":{}}}",
        valid,
        verify_ms,
        wire_sig.len()
    );
    if !valid {
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: mantis-pq <keygen|keygen-deterministic|sign|sign-stdin|verify|verify-stdin|stealth-keygen|stealth-addr|stealth-enc|stealth-dec|stealth-scan> ...");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "keygen" => {
            if args.len() < 3 {
                eprintln!("Usage: mantis-pq keygen <keyfile>");
                std::process::exit(2);
            }
            let keyfile = &args[2];
            let sk_len = sign_key_size(FN_DSA_LOGN_512);
            let vk_len = vrfy_key_size(FN_DSA_LOGN_512);
            let t0 = Instant::now();
            let mut kg = Box::new(KeyPairGeneratorStandard::default());
            let mut sk = vec![0u8; sk_len];
            let mut vk = vec![0u8; vk_len];
            kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sk, &mut vk);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;

            let mut blob = Vec::with_capacity(4 + sk_len + vk_len);
            blob.extend_from_slice(&(sk_len as u32).to_le_bytes());
            blob.extend_from_slice(&sk);
            blob.extend_from_slice(&vk);
            fs::write(keyfile, &blob).expect("failed to write pq keyfile");

            println!(
                "{{\"algorithm\":\"FN-DSA-512 (Falcon-512) + solana-pq-wire\",\"pk_bytes\":{},\"sk_bytes\":{},\"sig_bytes\":{},\"keygen_ms\":{:.3}}}",
                vk_len, sk_len, FALCON512_SIG_BYTES, ms
            );
        }
        "keygen-deterministic" => {
            // Reads 32-byte hex seed from stdin (never CLI args); outputs key_blob_hex to stdout without writing any file.
            let seed_vec = read_stdin_hex().expect("failed to read 32-byte hex seed from stdin");
            if seed_vec.len() != 32 {
                eprintln!("seed must be exactly 32 bytes (64 hex chars)");
                std::process::exit(2);
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&seed_vec);
            let mut rng = ChaCha20Rng::from_seed(seed);

            let sk_len = sign_key_size(FN_DSA_LOGN_512);
            let vk_len = vrfy_key_size(FN_DSA_LOGN_512);
            let t0 = Instant::now();
            let mut kg = Box::new(KeyPairGeneratorStandard::default());
            let mut sk = vec![0u8; sk_len];
            let mut vk = vec![0u8; vk_len];
            kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;

            let mut blob = Vec::with_capacity(4 + sk_len + vk_len);
            blob.extend_from_slice(&(sk_len as u32).to_le_bytes());
            blob.extend_from_slice(&sk);
            blob.extend_from_slice(&vk);

            println!(
                "{{\"algorithm\":\"FN-DSA-512 (Falcon-512) + solana-pq-wire\",\"pk_bytes\":{},\"sk_bytes\":{},\"sig_bytes\":{},\"keygen_ms\":{:.3},\"key_blob_hex\":\"{}\"}}",
                vk_len,
                sk_len,
                FALCON512_SIG_BYTES,
                ms,
                to_hex(&blob)
            );
        }
        "sign" => {
            if args.len() < 4 {
                eprintln!("Usage: mantis-pq sign <keyfile> <msg_hex>");
                std::process::exit(2);
            }
            let blob = fs::read(&args[2]).expect("failed to read pq keyfile");
            let msg = from_hex(&args[3]).expect("invalid msg hex");
            do_sign(&blob, &msg);
        }
        "sign-stdin" => {
            if args.len() < 3 {
                eprintln!("Usage: mantis-pq sign-stdin <msg_hex>  (reads key_blob hex from stdin)");
                std::process::exit(2);
            }
            let blob = read_stdin_hex().expect("failed to read key_blob hex from stdin");
            let msg = from_hex(&args[2]).expect("invalid msg hex");
            do_sign(&blob, &msg);
        }
        "verify" => {
            if args.len() < 5 {
                eprintln!("Usage: mantis-pq verify <keyfile> <msg_hex> <wire_sig_hex>");
                std::process::exit(2);
            }
            let blob = fs::read(&args[2]).expect("failed to read pq keyfile");
            let msg = from_hex(&args[3]).expect("invalid msg hex");
            let wire_sig = from_hex(&args[4]).expect("invalid wire_sig hex");
            do_verify(&blob, &msg, &wire_sig);
        }
        "verify-stdin" => {
            if args.len() < 4 {
                eprintln!("Usage: mantis-pq verify-stdin <msg_hex> <wire_sig_hex>  (reads key_blob hex from stdin)");
                std::process::exit(2);
            }
            let blob = read_stdin_hex().expect("failed to read key_blob hex from stdin");
            let msg = from_hex(&args[2]).expect("invalid msg hex");
            let wire_sig = from_hex(&args[3]).expect("invalid wire_sig hex");
            do_verify(&blob, &msg, &wire_sig);
        }
        "stealth-keygen" => {
            let t0 = Instant::now();
            let dk = stealthkem::keygen();
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"ok\":true,\"algorithm\":\"StealthKEM Diversified ML-KEM-1024\",\"dk_bytes\":32,\"dk_hex\":\"{}\",\"keygen_ms\":{:.3}}}",
                to_hex(&dk),
                ms
            );
        }
        "stealth-addr" => {
            // stdin: dk hex; optional arg: 16-byte diversifier hex (else random)
            let dk_vec = read_stdin_hex().expect("failed to read viewing key hex from stdin");
            if dk_vec.len() != 32 {
                eprintln!("viewing key must be exactly 32 bytes");
                std::process::exit(2);
            }
            let mut dk = [0u8; 32];
            dk.copy_from_slice(&dk_vec);
            let d = if args.len() >= 3 {
                let dv = from_hex(&args[2]).expect("invalid diversifier hex");
                if dv.len() != 16 {
                    eprintln!("diversifier must be exactly 16 bytes");
                    std::process::exit(2);
                }
                let mut d = [0u8; 16];
                d.copy_from_slice(&dv);
                d
            } else {
                stealthkem::random_d()
            };
            let t0 = Instant::now();
            let addr = stealthkem::addr(&dk, &d);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"ok\":true,\"addr_bytes\":{},\"d_hex\":\"{}\",\"g_hex\":\"{}\",\"addr_hex\":\"{}\",\"addr_ms\":{:.3}}}",
                addr.len(),
                to_hex(&d),
                to_hex(&addr[16..48]),
                to_hex(&addr),
                ms
            );
        }
        "stealth-enc" => {
            // args: addr_hex mu_hex ad_hex [cx_hex]
            if args.len() < 5 {
                eprintln!("Usage: mantis-pq stealth-enc <addr_hex> <mu_hex> <ad_hex> [cx_hex]");
                std::process::exit(2);
            }
            let addr = from_hex(&args[2]).expect("invalid addr hex");
            let mu_v = from_hex(&args[3]).expect("invalid mu hex");
            let ad_v = from_hex(&args[4]).expect("invalid ad hex");
            if mu_v.len() != 32 || ad_v.len() != 32 {
                eprintln!("mu and ad must be 32 bytes");
                std::process::exit(2);
            }
            let mut mu = [0u8; 32];
            let mut ad = [0u8; 32];
            mu.copy_from_slice(&mu_v);
            ad.copy_from_slice(&ad_v);
            let cx = if args.len() >= 6 {
                Some(from_hex(&args[5]).expect("invalid cx hex"))
            } else {
                None
            };
            let t0 = Instant::now();
            match stealthkem::enc(&addr, &mu, &ad, cx.as_deref()) {
                Some((ct, k)) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    println!(
                        "{{\"ok\":true,\"ct_bytes\":{},\"ct_hex\":\"{}\",\"k_hex\":\"{}\",\"enc_ms\":{:.3}}}",
                        ct.len(),
                        to_hex(&ct),
                        to_hex(&k),
                        ms
                    );
                }
                None => {
                    eprintln!("encapsulation refused");
                    std::process::exit(1);
                }
            }
        }
        "stealth-dec" => {
            // stdin: dk hex; args: ct_hex ad_hex [cx_hex]
            if args.len() < 4 {
                eprintln!("Usage: mantis-pq stealth-dec <ct_hex> <ad_hex> [cx_hex]  (reads dk hex from stdin)");
                std::process::exit(2);
            }
            let dk_vec = read_stdin_hex().expect("failed to read viewing key hex from stdin");
            if dk_vec.len() != 32 {
                eprintln!("viewing key must be exactly 32 bytes");
                std::process::exit(2);
            }
            let mut dk = [0u8; 32];
            dk.copy_from_slice(&dk_vec);
            let ct = from_hex(&args[2]).expect("invalid ct hex");
            let ad_v = from_hex(&args[3]).expect("invalid ad hex");
            if ad_v.len() != 32 {
                eprintln!("ad must be 32 bytes");
                std::process::exit(2);
            }
            let mut ad = [0u8; 32];
            ad.copy_from_slice(&ad_v);
            let cx = if args.len() >= 5 {
                Some(from_hex(&args[4]).expect("invalid cx hex"))
            } else {
                None
            };
            let t0 = Instant::now();
            let out = stealthkem::dec(&dk, &ct, &ad, cx.as_deref());
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"ok\":true,\"matched\":{},\"d_hex\":\"{}\",\"mu_hex\":\"{}\",\"k_hex\":\"{}\",\"dec_ms\":{:.3}}}",
                out.ok,
                if out.ok { to_hex(&out.d) } else { String::new() },
                if out.ok { to_hex(&out.mu) } else { String::new() },
                if out.ok { to_hex(&out.key) } else { String::new() },
                ms
            );
            if !out.ok {
                std::process::exit(1);
            }
        }
        "stealth-scan" => {
            // stdin JSON: {"dk_hex":"...","ad_hex":"...","packets":["cthex",...]}
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).expect("failed to read scan JSON from stdin");
            let dk_hex = json_str(&buf, "dk_hex").unwrap_or_default();
            let ad_hex = json_str(&buf, "ad_hex").unwrap_or_default();
            let packets = json_str_array(&buf, "packets");
            let dk_vec = from_hex(&dk_hex).expect("invalid dk hex");
            let ad_v = from_hex(&ad_hex).expect("invalid ad hex");
            if dk_vec.len() != 32 || ad_v.len() != 32 {
                eprintln!("dk and ad must be 32 bytes");
                std::process::exit(2);
            }
            let mut dk = [0u8; 32];
            let mut ad = [0u8; 32];
            dk.copy_from_slice(&dk_vec);
            ad.copy_from_slice(&ad_v);
            let t0 = Instant::now();
            let mut matched = Vec::new();
            for (i, phex) in packets.iter().enumerate() {
                let ct = match from_hex(phex) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let out = stealthkem::dec(&dk, &ct, &ad, None);
                if out.ok {
                    matched.push(format!(
                        "{{\"index\":{},\"d_hex\":\"{}\",\"mu_hex\":\"{}\"}}",
                        i,
                        to_hex(&out.d),
                        to_hex(&out.mu)
                    ));
                }
            }
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"ok\":true,\"packets\":{},\"matched\":{},\"matches\":[{}],\"scan_ms\":{:.3},\"native_rust\":true}}",
                packets.len(),
                matched.len(),
                matched.join(","),
                ms
            );
        }
        other => {
            eprintln!("Unknown command: {}", other);
            std::process::exit(2);
        }
    }
}
