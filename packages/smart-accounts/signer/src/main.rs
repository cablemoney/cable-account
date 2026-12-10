// SPDX-License-Identifier: UNLICENSED

use hashsigs_rs::{
    bindings::{sphincs_plus_c_keygen, sphincs_plus_c_sign},
    profiles::p256s::Profile256s,
    shrincs::{signature::encode_stateful_envelope, signer::ShrincsSigner},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, Read};
use zeroize::Zeroizing;

const LEAF_LIMIT: u32 = 16;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    StatefulKey,
    StatelessKey,
    SignStateful { leaf: u32, digest: String },
    SignStateless { digest: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    seed: String,
    request: Request,
}

fn word(value: &str) -> Result<[u8; 32], &'static str> {
    let mut result = [0; 32];
    let value = value.strip_prefix("0x").ok_or("missing hex prefix")?;
    hex::decode_to_slice(value, &mut result).map_err(|_| "invalid 32-byte value")?;
    Ok(result)
}

fn encode(value: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(value))
}

fn run(input: Input) -> Result<Value, &'static str> {
    let seed_text = Zeroizing::new(input.seed);
    let seed = Zeroizing::new(word(&seed_text)?);
    let seed = &*seed;
    match input.request {
        Request::StatefulKey | Request::SignStateful { .. } => {
            let (signing_key, public_key) =
                ShrincsSigner::keygen::<Profile256s, 64, 8>(seed, LEAF_LIMIT)
                    .ok_or("SHRINCS key generation failed")?;
            if let Request::SignStateful { leaf, digest } = input.request {
                let signature = ShrincsSigner::sign_stateful_adapter_at_leaf::<Profile256s, 64>(
                    &signing_key,
                    &public_key,
                    leaf,
                    word(&digest)?,
                )
                .ok_or("SHRINCS signing failed")?;
                if signature.leaf_index() != Some(leaf) {
                    return Err("unexpected SHRINCS leaf");
                }
                Ok(
                    json!({ "signature": encode(encode_stateful_envelope(&public_key, &signature)) }),
                )
            } else {
                Ok(json!({
                    "statefulPublicKey": encode(public_key.stateful_public_key),
                    "commitment": encode(public_key.public_key_commitment)
                }))
            }
        }
        Request::StatelessKey | Request::SignStateless { .. } => {
            let key = sphincs_plus_c_keygen::<Profile256s, 8>(seed)
                .map_err(|_| "SPHINCS+C key generation failed")?;
            if let Request::SignStateless { digest } = input.request {
                let signature = sphincs_plus_c_sign::<Profile256s, 8>(&word(&digest)?, &key)
                    .map_err(|_| "SPHINCS+C signing failed")?;
                Ok(json!({ "signature": encode(signature) }))
            } else {
                Ok(json!({
                    "seed": encode(key.public_key.pk_seed.as_bytes()),
                    "root": encode(key.public_key.root.as_bytes())
                }))
            }
        }
    }
}

fn main() -> Result<(), &'static str> {
    let mut input = Zeroizing::new(Vec::new());
    io::stdin()
        .take(4097)
        .read_to_end(&mut input)
        .map_err(|_| "failed to read signer request")?;
    if input.len() > 4096 {
        return Err("signer request too large");
    }
    let input = serde_json::from_slice(&input).map_err(|_| "invalid signer request")?;
    println!("{}", run(input)?);
    Ok(())
}
