#![deny(clippy::unwrap_used, clippy::expect_used)]
use anyhow::{anyhow, Result};
// use argon2::{
//     password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
//     Argon2,
// };
use tracing::info;
//do pub use then can call it using hashassin_core::Md5 in cli
use ascon_hash::AsconHash;
use clap::ValueEnum;
use md5::Md5;
use rand::Rng;
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};

//for converting vec to byte array
use std::{convert::TryInto, num::NonZeroUsize};

#[derive(ValueEnum, Debug, Clone)]
pub enum HashAlgo {
    //Argon2,
    Sha256,
    Sha512,
    Sha3_256,
    Sha3_512,
    Ascon,
    Md5,
}

/// Algorithms to choose from: argon2, ascon, sha3-512, sha3-256, sha512, sha256, md5.
/// Takes a password string and converts it to hash using selected algorithm. Returns the hashed password as a String.
pub fn hash_password(algo: HashAlgo, password: &str) -> Result<Vec<u8>> {
    let password_hash: Vec<u8> = match algo {
        HashAlgo::Ascon => {
            let mut hasher = AsconHash::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(ascon_hash)
            //result
        }
        HashAlgo::Sha3_256 => {
            let mut hasher = Sha3_256::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(hash3_256)
            //result
        }
        HashAlgo::Sha3_512 => {
            let mut hasher = Sha3_512::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(hash3_512)
            //result
        }
        HashAlgo::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(hash256)
            //result
        }
        HashAlgo::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(hash512)
            //result
        }

        HashAlgo::Md5 => {
            let mut hasher = Md5::new();
            hasher.update(password.as_bytes());
            hasher.finalize().to_vec()
            // let result = format!("{:?}", hash256);
            //hex::encode(hashmd5)
            //result
        } // HashAlgo::Argon2 => {
          //     //https://docs.rs/argon2/latest/argon2/
          //     // create salt
          //     let salt = SaltString::generate(&mut OsRng);
          //     // Argon2 with default params (Argon2id v19)
          //     let argon2 = Argon2::default();
          //     //hash_password wants bytes
          //     let password_bytes = password.as_bytes();
          //     // Hash password to PHC string ($argon2id$v=19$...) ... doesn't look like normal hash
          //     argon2
          //         .hash_password(password_bytes, &salt)
          //         //converts any error caused by hash_passwords into an anyhow::Error
          //         .map_err(|_| anyhow!("Argon2 hash error"))?
          //         .to_string()
          // }
    };
    Ok(password_hash)
}

//implement errors here, if you have Ok() and Err(e) move that here
//use this_error crate(on blessed.rs) and do #[dervice(Error, Debug)]

//moved gen_pass reusable stuff here:

///Generate ONE random password based on the max and min char parameters
/// The password generated will randomly select a length within the range of min_char - max_char
/// then it will call gen_char, which randomly generates one char of readable ascii until we have a password that is of the length decided
pub fn gen_password(min_chars: u32, max_chars: u32) -> String {
    //pick a number between max and min chars to be the length of the password
    let pass_length = rand::thread_rng().gen_range(min_chars..max_chars + 1);

    //create a mut string to hold our result
    let mut result_password = String::new();

    for _ in 0..pass_length {
        result_password.push(gen_char());
    }

    result_password
}

/// generate ONE random char of readable ASCII (32-126)
fn gen_char() -> char {
    rand::thread_rng().gen_range(32..127) as u8 as char
}

// edge cases:
// password length > hashlength
// professors code move to libc

//round was link_number in fizzbuzz
//need to return a result because I am using hash vec of bytes instead of byte array

// THIS IS TEMPOSRY NEED TO MAKE THIS ONLY NONZEROUSIZE everywhere
pub fn reduction_function(
    hash: &Vec<u8>,
    link_number: u128,
    password_length: NonZeroUsize,
) -> Result<String> {
    //can use this to later allow multiple hash types
    if hash.len() != 16 {
        panic!("hash needs to be 16 bytes for MD5");
    }
    //this line allows my previous code to work with professors reductions funtion by converting the byte vector into a byte array
    //working rn but gives error every once in a while consider changing
    let hash_array: [u8; 16] = hash.as_slice().try_into()?;

    //need radix to be the set of all printable ascii characters 32..=126
    let radix: u128 = 95;
    //this converts from big endian bytes - maybe change to ne
    //link number here might not be that it seems to be a number that is used to adjust the password to avoid merging
    //transforming the hash bytes into an integer and then adjusting by this link_number - need to rethink link_number
    let password_num = u128::from_ne_bytes(hash_array) + link_number;

    let password_length_u32 = password_length
        .get()
        .try_into()
        .map_err(|_| anyhow!("Password length exceeds u32::MAX"))?;
    // calculate number of possible passwords
    let size_of_p: u128 = radix.pow(password_length_u32);

    //apply mod based on size off password - this is mapping hash back to plaintext(reduction by using mod)
    let reduced_password_num = password_num % size_of_p;

    info!(
        "password numeric: {reduced_password_num}, bytes: {:?}",
        reduced_password_num.to_ne_bytes()
    );

    //convert the bytes // wrapped in Ok because compiler said to do
    Ok(encode(reduced_password_num, password_length_u32, radix))
}

fn encode(mut num: u128, password_length: u32, radix: u128) -> String {
    //starts printable ascii chacters [32..=126]
    let charset_start = 32;

    let mut ret = String::new();

    while ret.len() < password_length as usize {
        let rem = (num % radix) as u8 + charset_start;
        ret.push(rem as char);
        num /= radix;
    }
    //this just reverses the string, if this becomes a bottle neck try to insert in order using index and a counter or something like that
    ret.chars().rev().collect()
}

// enum errors{
//     fileopenerr,
//     err1,
//     err2,
//     err3,
// }
//handle errors here if you want

// pub enum passgenerr{
//     #[error("cant convert bytes to utf8 strng")]
//     Utf8Parse{
//         #[from]
//         source: FromUtf8Error
//     }
// }
