use std::env;
use std::fs;
use std::time::Instant;

use fn_dsa::{
    sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, VerifyingKey, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use rand::rngs::OsRng;
use solana_pq_wire::{
    decode_falcon512_sig, decode_frame, encode_falcon512_sig, encode_frame, EpochKeyTable, KeyKind,
    FALCON512_PK_BYTES, FALCON512_SIG_BYTES,
};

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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: mantis-pq <keygen|sign|verify> <keyfile> [msg_hex] [wire_sig_hex]");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "keygen" => {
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
        "sign" => {
            if args.len() < 4 {
                eprintln!("Usage: mantis-pq sign <keyfile> <msg_hex>");
                std::process::exit(2);
            }
            let blob = fs::read(&args[2]).expect("failed to read pq keyfile");
            let sk_len = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
            let sk = &blob[4..4 + sk_len];
            let vk = &blob[4 + sk_len..];
            let msg = from_hex(&args[3]).expect("invalid msg hex");

            let t0 = Instant::now();
            let mut signer = Box::new(SigningKeyStandard::decode(sk).expect("invalid sk"));
            let mut sig = [0u8; FALCON512_SIG_BYTES];
            signer.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);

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
        "verify" => {
            if args.len() < 5 {
                eprintln!("Usage: mantis-pq verify <keyfile> <msg_hex> <wire_sig_hex>");
                std::process::exit(2);
            }
            let blob = fs::read(&args[2]).expect("failed to read pq keyfile");
            let sk_len = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
            let vk = &blob[4 + sk_len..];
            let msg = from_hex(&args[3]).expect("invalid msg hex");
            let wire_sig = from_hex(&args[4]).expect("invalid wire_sig hex");

            let t0 = Instant::now();
            let valid = match decode_falcon512_sig(&wire_sig) {
                Ok(raw_sig) => {
                    let mut table = EpochKeyTable::new(1, 64);
                    let _ = table.intern(KeyKind::Falcon512, vk).unwrap();
                    let frame = encode_frame(&mut table, KeyKind::Falcon512, vk, &raw_sig).unwrap();
                    match decode_frame(&table, &frame) {
                        Ok(dec) if dec.pk.len() == FALCON512_PK_BYTES => {
                            let verifier = VerifyingKey512::decode(&dec.pk).expect("invalid vk");
                            verifier.verify(&dec.sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg)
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
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            std::process::exit(2);
        }
    }
}
