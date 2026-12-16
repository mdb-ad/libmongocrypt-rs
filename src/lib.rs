#![deny(unsafe_code)]

mod automatic;
mod bounds;
mod command;
mod crypto;
mod engine;
#[allow(unsafe_code)]
mod ffi;
#[allow(unsafe_code)]
mod hooks;
mod keys;
mod kmip;
mod kms;
#[allow(unsafe_code)]
mod kms_message;
mod maintenance;
mod marking;
mod oauth;
mod provider;
mod qe;
mod qe_tokens;
mod range;
mod range_decimal;
mod range_encoding;
mod range_prefix;
mod range_tree;
#[allow(unsafe_code)]
mod shared;
mod text;
mod text_fold;
mod text_sets;
mod wire;

type Result<T> = std::result::Result<T, &'static str>;
type Id = [u8; 16];
type Key = zeroize::Zeroizing<[u8; 96]>;
type Bytes = zeroize::Zeroizing<Vec<u8>>;
