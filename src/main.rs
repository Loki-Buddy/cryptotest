use argon2::{Argon2, Params, Algorithm, Version};
use base64::{Engine as _, engine::general_purpose};
use chacha20poly1305::{
    ChaCha20Poly1305, Key,
    aead::{Aead, KeyInit},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, time::Instant};
use zeroize::Zeroize;

// ====== Modelle ======
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Entry {
    title: String,
    username: String,
    password: String, // Demo-Zweck! In real life nicht im Klartext halten
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct VaultHeader {
    version: u32,
    kdf: String,
    kdf_params: KdfParams,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct KdfParams {
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16; // 16–32 üblich

fn derive_key_from_password(
    master_password: &SecretString,
    salt: &[u8],
    params: &KdfParams,
) -> Key {
    let argon2_params = Params::new(
        params.m_cost,
        params.t_cost,
        params.p_cost,
        Some(32)
    ).expect("Argon2 params invalid");

    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        argon2_params
    );

    let start = Instant::now();
    let mut key_bytes = vec![0u8; 32];
    println!(
        "[KDF] Starte Argon2id: m_cost={} KiB, t_cost={}, p_cost={}",
        params.m_cost, params.t_cost, params.p_cost
    );
    
    argon
        .hash_password_into(
            master_password.expose_secret().as_bytes(),
            salt,
            &mut key_bytes,
        )
        .expect("KDF fehlgeschlagen");
    
    let dur = start.elapsed();
    println!(
        "[KDF] Fertig in {:?} — Keylen={} bytes",
        dur,
        key_bytes.len()
    );

    // Konvertiere Vec<u8> -> [u8;32] -> Key ohne deprecated from_slice
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .expect("key length must be 32");
    key_bytes.zeroize(); // Originalpuffer sicher löschen

    // key_array in GenericArray/Key konvertieren (From/Into impl in generic-array 1.x)
    let key: Key = key_array.into();
    key
}

fn encrypt_vault(master_password: SecretString, plaintext_json: &str) -> String {
    let params = KdfParams {
        m_cost: 19456,
        t_cost: 2,
        p_cost: 1,
    }; // ~19MB, moderate

    // Salt & Nonce
    let mut salt = vec![0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).expect("Salt RNG");
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).expect("Nonce RNG");
    println!(
        "[ENC] Salt={} bytes, Nonce={} bytes",
        salt.len(),
        nonce.len()
    );

    let key = derive_key_from_password(&master_password, &salt, &params);
    drop(master_password); // zeroized beim Drop

    let cipher = ChaCha20Poly1305::new(&key);
    let ciphertext = cipher
        .encrypt((&nonce).into(), plaintext_json.as_bytes())
        .expect("AEAD encrypt failed");
    println!("[ENC] Ciphertext size: {} bytes", ciphertext.len());

    let header = VaultHeader {
        version: 1,
        kdf: "argon2id".into(),
        kdf_params: params,
        salt_b64: general_purpose::STANDARD.encode(&salt),
        nonce_b64: general_purpose::STANDARD.encode(&nonce),
        ciphertext_b64: general_purpose::STANDARD.encode(&ciphertext),
    };

    let json = serde_json::to_string_pretty(&header).expect("serde header");
    println!("[ENC] Header JSON length: {} bytes", json.len());
    json
}

fn decrypt_vault(master_password: SecretString, header_json: &str) -> String {
    let header: VaultHeader = serde_json::from_str(header_json).expect("header parse");
    println!("[DEC] Version={}, KDF={}", header.version, header.kdf);

    let salt = general_purpose::STANDARD
        .decode(&header.salt_b64)
        .expect("salt b64");
    let nonce = general_purpose::STANDARD
        .decode(&header.nonce_b64)
        .expect("nonce b64");
    let ciphertext = general_purpose::STANDARD
        .decode(&header.ciphertext_b64)
        .expect("ct b64");
    println!(
        "[DEC] Salt={} bytes, Nonce={} bytes, Ciphertext={} bytes",
        salt.len(),
        nonce.len(),
        ciphertext.len()
    );

    let key = derive_key_from_password(&master_password, &salt, &header.kdf_params);
    drop(master_password);

    let cipher = ChaCha20Poly1305::new(&key);
    let plaintext = cipher
        .decrypt((&(*nonce)).into(), ciphertext.as_ref())
        .expect("AEAD decrypt failed");

    println!("[DEC] Plaintext bytes: {}", plaintext.len());
    String::from_utf8(plaintext).expect("utf8")
}

fn vault_path() -> PathBuf {
    std::env::current_dir().unwrap().join("vault.json")
}

fn main() {
    // Demo-Daten
    let entries = vec![
        Entry {
            title: "GitHub".into(),
            username: "max".into(),
            password: "s3cr3t!".into(),
        },
        Entry {
            title: "Mail".into(),
            username: "max@example.com".into(),
            password: "H0rsT#2025".into(),
        },
    ];

    let entries_json = serde_json::to_string_pretty(&entries).unwrap();
    println!("[MAIN] Entries JSON length: {} bytes", entries_json.len());

    // Master-Passwort (Demo):
    let master = SecretString::new("correct horse battery staple".to_string().into());

    // Verschlüsseln & schreiben
    let vault_json = encrypt_vault(master.clone(), &entries_json);
    let path = vault_path();
    fs::write(&path, &vault_json).expect("write vault.json");
    println!(
        "[MAIN] vault.json geschrieben: {} bytes -> {}",
        vault_json.len(),
        path.display()
    );

    // Lesen & entschlüsseln
    let loaded = fs::read_to_string(&path).expect("read vault.json");
    let decrypted = decrypt_vault(master, &loaded);
    println!("[MAIN] Entschlüsselt: {} bytes", decrypted.len());

    let back: Vec<Entry> = serde_json::from_str(&decrypted).expect("entries parse");
    println!("[MAIN] Wiederhergestellte Einträge: {}", back.len());
    for (i, e) in back.iter().enumerate() {
        println!(" {}. {} — {} / {}", i + 1, e.title, e.username, e.password);
    }

    println!("[DONE] Demo erfolgreich beendet.");
}
