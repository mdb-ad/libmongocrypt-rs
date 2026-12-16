//! Standalone integration smoke test for the Rust driver's `in-use-encryption`
//! feature (explicit CSFLE via `ClientEncryption`) against a local mongod.
//!
//! Build:
//!   MONGOCRYPT_LIB_DIR=$HOME/mongo/libmongocrypt/install/lib cargo build
//!
//! Run (macOS):
//!   DYLD_LIBRARY_PATH=$HOME/mongo/libmongocrypt/install/lib \
//!   MONGO_URI="mongodb://localhost:27017/?directConnection=true" \
//!   ./target/debug/driver-smoke

use mongocrypt::ctx::Algorithm;
use mongodb::{
    Client, Namespace,
    bson::{Binary, RawBson, doc},
    client_encryption::{AwsMasterKey, ClientEncryption, KmipMasterKey, LocalMasterKey, MasterKey},
    options::TlsOptions,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    let aws = mode.as_deref() == Some("--aws");
    let kmip = mode.as_deref() == Some("--kmip");
    let uri = if aws || kmip {
        args.next().expect("expected disposable replica set URI")
    } else {
        std::env::var("MONGO_URI")
            .unwrap_or_else(|_| "mongodb://localhost:27017/?directConnection=true".to_string())
    };
    let client = Client::with_uri_str(&uri)
        .await
        .expect("failed to connect to local mongod");
    client
        .database("admin")
        .run_command(doc! { "ping": 1 })
        .await
        .expect("ping failed");

    let mut tls = None;
    let (provider, config, master) = if kmip {
        let endpoint = args.next().expect("expected KMIP endpoint");
        tls = Some(
            TlsOptions::builder()
                .ca_file_path(std::path::PathBuf::from(args.next().expect("expected CA")))
                .cert_key_file_path(std::path::PathBuf::from(
                    args.next().expect("expected client PEM"),
                ))
                .build(),
        );
        let delegated = args
            .next()
            .expect("expected KMIP mode")
            .parse::<bool>()
            .unwrap();
        let key = KmipMasterKey::builder().delegated(delegated).build();
        (
            mongocrypt::ctx::KmsProvider::kmip(),
            doc! {"endpoint":endpoint},
            MasterKey::Kmip(key),
        )
    } else if aws {
        let access = std::env::var("MONGOC_TEST_AWS_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("FLE_AWS_KEY"))
            .expect("AWS test key ID");
        let secret = std::env::var("MONGOC_TEST_AWS_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("FLE_AWS_SECRET"))
            .expect("AWS test secret");
        let mut config = doc! {"accessKeyId":access, "secretAccessKey":secret};
        if let Ok(token) = std::env::var("MONGOC_TEST_AWS_SESSION_TOKEN") {
            config.insert("sessionToken", token);
        }
        let key = AwsMasterKey::builder()
            .region("us-east-1")
            .key(args.next().expect("expected test key ARN"))
            .build();
        (
            mongocrypt::ctx::KmsProvider::aws(),
            config,
            MasterKey::Aws(key),
        )
    } else {
        let key = Binary {
            subtype: mongodb::bson::spec::BinarySubtype::Generic,
            bytes: (0..96u8).collect(),
        };
        (
            mongocrypt::ctx::KmsProvider::local(),
            doc! {"key":key},
            MasterKey::Local(LocalMasterKey::builder().build()),
        )
    };

    let alias = format!("driver-smoke-{}", mongodb::bson::oid::ObjectId::new());
    let client_encryption = ClientEncryption::new(
        client.clone(),
        Namespace::new("driver_smoke", "key_vault"),
        [(provider, config, tls)],
    )
    .expect("failed to build ClientEncryption");

    // --- create_data_key ------------------------------------------------
    let key_id = client_encryption
        .create_data_key(master)
        .key_alt_names(vec![alias.clone()])
        .await
        .expect("create_data_key failed");
    println!("create_data_key: ok (uuid {:?})", key_id.bytes);

    // --- encrypt deterministic -------------------------------------------
    let plaintext = "driver-smoke deterministic payload";
    let det_ct = client_encryption
        .encrypt(plaintext, key_id.clone(), Algorithm::Deterministic)
        .await
        .expect("deterministic encrypt failed");
    println!("encrypt (deterministic): ok ({} bytes)", det_ct.bytes.len());

    // --- encrypt random ----------------------------------------------------
    let rnd_ct = client_encryption
        .encrypt(
            "driver-smoke random payload",
            key_id.clone(),
            Algorithm::Random,
        )
        .await
        .expect("random encrypt failed");
    println!("encrypt (random): ok ({} bytes)", rnd_ct.bytes.len());

    // Deterministic ciphertexts of the same plaintext must be equal; random ones
    // encrypt the same plaintext differently.
    let det_ct2 = client_encryption
        .encrypt(plaintext, key_id.clone(), Algorithm::Deterministic)
        .await
        .expect("deterministic encrypt failed");
    assert_eq!(
        det_ct.bytes, det_ct2.bytes,
        "deterministic ciphertext must be stable"
    );
    let other = client_encryption
        .encrypt(
            "driver-smoke random payload",
            key_id.clone(),
            Algorithm::Random,
        )
        .await
        .unwrap();
    assert_ne!(
        other.bytes, rnd_ct.bytes,
        "random encryption repeated its IV"
    );

    // --- decrypt ------------------------------------------------------------
    let det_pt = client_encryption
        .decrypt(det_ct.as_raw_binary())
        .await
        .expect("decrypt failed");
    assert_eq!(
        det_pt,
        RawBson::from(plaintext),
        "deterministic roundtrip failed"
    );
    let rnd_pt = client_encryption
        .decrypt(rnd_ct.as_raw_binary())
        .await
        .expect("decrypt failed");
    assert_eq!(
        rnd_pt,
        RawBson::from("driver-smoke random payload"),
        "random roundtrip failed"
    );
    println!("decrypt: ok (deterministic + random roundtrip)");

    // --- key alt name ------------------------------------------------------
    let alt_ct = client_encryption
        .encrypt(plaintext, alias.clone(), Algorithm::Deterministic)
        .await
        .expect("encrypt by alt name failed");
    assert_eq!(alt_ct, det_ct);
    let alt_pt = client_encryption
        .decrypt(alt_ct.as_raw_binary())
        .await
        .expect("decrypt by alt name failed");
    assert_eq!(
        alt_pt,
        RawBson::from(plaintext),
        "alt-name roundtrip failed"
    );

    let key_by_alt = client_encryption
        .get_key_by_alt_name(&alias)
        .await
        .expect("get_key_by_alt_name failed")
        .expect("key not found by alt name");
    assert_eq!(
        key_by_alt.get_binary("_id").unwrap().to_binary(),
        key_id,
        "key found by alt name does not match created key"
    );
    println!("key alt name: ok (encrypt/decrypt/get_key_by_alt_name)");

    client_encryption
        .delete_key(&key_id)
        .await
        .expect("delete test key");

    println!("SMOKE TEST PASSED");
}
