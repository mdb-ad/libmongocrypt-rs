fn main() {
    // Link the static kms-message library built by the sibling libmongocrypt
    // checkout. Only kms-message is linked here, never libmongocrypt.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let kms_dir =
        std::path::Path::new(&manifest_dir).join("../libmongocrypt/cmake-build/kms-message");
    let archive = kms_dir.join("libkms_message-static.a");
    println!("cargo:rustc-link-search=native={}", kms_dir.display());
    println!("cargo:rustc-link-lib=static=kms_message-static");
    println!("cargo:rerun-if-changed={}", archive.display());

    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => {
            println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libmongocrypt.0.dylib");
            // kms-message was built with its Apple CommonCrypto backend; these
            // frameworks satisfy its undefined symbols and are pulled into
            // consumers of the static archive.
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=CoreFoundation");
        }
        Ok("linux") => println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libmongocrypt.so.0"),
        _ => {}
    }
}
