use argon2::{Argon2, Params, Algorithm, Version};
use base64::{Engine as _, engine::general_purpose};
use chacha20poly1305::{
    ChaCha20Poly1305, Key,
    aead::{Aead, KeyInit},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Instant};
use zeroize::Zeroize;

// ====== Modelle ======
#[derive(Serialize, Deserialize, Debug, Clone)]
struct B4puser {
    user_name: String,
    user_email: String,
    master_password: String,
    salt: String,
    nonce: String,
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

#[derive(Serialize, Deserialize, Debug)]
struct Account {
    service: String,
    service_email: String,
    service_username: Option<String>,
    encrypted_password: String,
    salt: String,
    nonce: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ApiResponse {
    success: bool,
    message: String,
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

use reqwest::Client;
use std::error::Error;

async fn save_encrypted_account(
    client: &Client,
    account: &B4puser,
    encrypted_data: &[u8],
    salt: &[u8],
    nonce: &[u8],
) -> Result<ApiResponse, Box<dyn Error>> {
    let request = Account {
        service: account.title.clone(),
        service_email: account.username.clone(),
        service_username: Some(account.username.clone()),
        encrypted_password: general_purpose::STANDARD.encode(encrypted_data),
        salt: general_purpose::STANDARD.encode(salt),
        nonce: general_purpose::STANDARD.encode(nonce),
    };

    let response = client
        .post("http://localhost:3000/api/accounts")
        .json(&request)
        .send()
        .await?
        .json::<ApiResponse>()
        .await?;

    Ok(response)
}

async fn encrypt_and_save_B4puser(
    client: &Client,
    master_password: &SecretString,
    B4puser: &B4puser,
) -> Result<(), Box<dyn Error>> {
    let params = KdfParams {
        m_cost: 19456,
        t_cost: 2,
        p_cost: 1,
    };

    // Salt & Nonce generieren
    let mut salt = vec![0u8; SALT_LEN];
    getrandom::getrandom(&mut salt)?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce)?;

    // Key ableiten und Passwort verschlüsseln
    let key = derive_key_from_password(master_password, &salt, &params);
    let cipher = ChaCha20Poly1305::new(&key);
    let ciphertext = cipher
        .encrypt((&nonce).into(), B4puser.password.as_bytes())
        .expect("AEAD encrypt failed");

    // An API senden
    let response = save_encrypted_account(client, B4puser, &ciphertext, &salt, &nonce).await?;
    
    if !response.success {
        return Err(format!("API Error: {}", response.message).into());
    }

    println!("Eintrag erfolgreich verschlüsselt und gespeichert: {}", B4puser.title);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = Client::new();
    
    // Demo-Eintrag
    let B4puser = B4puser {
        title: "GitHub".into(),
        username: "max@example.com".into(),
        password: "s3cr3t!".into(),
    };

    let master_password = SecretString::new("correct horse battery staple".to_string());

    // Verschlüsseln und an API senden
    encrypt_and_save_B4puser(&client, &master_password, &B4puser).await?;

    println!("Demo erfolgreich beendet.");
    Ok(())
}


