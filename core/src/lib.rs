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
use std::{
    convert::TryInto,
    fs::File,
    io::{BufRead, BufReader},
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
};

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

/// this is the reduction function that takes a hash as a Vec byte array and using the offset from the current round in loop calling function and mod creates a new password from the hash
pub fn reduction_function(
    hash: &Vec<u8>,
    link_number: u128,
    password_length: NonZeroUsize,
    hash_algo: HashAlgo,
) -> Result<String> {
    //can use this to later allow multiple hash types

    // might need to us the arbitrarily sized num using big num crate provided  - what is here might not be working - vec might be ok tho

    let hash_value: u128 = match hash_algo {
        HashAlgo::Md5 => {
            if hash.len() != 16 {
                return Err(anyhow!("Hash length for MD5 should be 16 bytes"));
            }
            // Convert the whole MD5 hash (16 bytes) directly to u128
            let bytes: [u8; 16] = hash
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("Failed to convert MD5 hash slice to u128"))?;
            u128::from_ne_bytes(bytes)
        }
        HashAlgo::Sha256 => {
            if hash.len() != 32 {
                return Err(anyhow!("Hash length for SHA256 should be 32 bytes"));
            }
            // still only taking the frist 16 bytes from sha for the reduction for simplicity
            let bytes: [u8; 16] = hash[..16]
                .try_into()
                .map_err(|_| anyhow!("Failed to convert SHA256 hash slice to u128"))?;
            u128::from_ne_bytes(bytes)
        }
        _ => {
            return Err(anyhow!(
                "only accepting md5 and sha256 for reduction function"
            ))
        }
    };

    let password_num = hash_value + link_number;

    //need radix to be the set of all printable ascii characters 32..=126
    let radix: u128 = 95;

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
/// encodes the reduced hash as an ascii string of the correct size
fn encode(mut num: u128, password_length: u32, radix: u128) -> String {
    //starts printable ascii chacters [32..=126]
    let charset_start = 32;

    let mut ret = String::new();

    while ret.len() < password_length as usize {
        let rem = (num % radix) as u8 + charset_start;
        ret.push(rem as char);
        num /= radix;
    }
    ret.chars().rev().collect()
}

pub fn read_rainbow_table(rainbow_table: PathBuf) -> Result<Arc<Vec<(String, String)>>> {
    let rainbow_table_file = File::open(rainbow_table)?;
    let table_reader = BufReader::new(rainbow_table_file);

    let mut rainbow_table = Vec::new();

    for line in table_reader.lines() {
        let line = line?.to_string();
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() == 2 {
            info!(
                "Rainbow Table Vector add start: {}, end:{}",
                parts[0].to_string(),
                parts[1].to_string()
            );
            rainbow_table.push((parts[0].to_string(), parts[1].to_string()));
        }
    }
    let rainbow_table = Arc::new(rainbow_table);
    Ok(rainbow_table)
}
/// Takes a hash, a rainbowtable in a vector, the hashing algorithm to use, the number of links in the table, and the size of the passwords
/// With this is cracks the hash by reducing the hash
/// each hash is reduced then that reduced hash is checked against the end of all the chains in the table
/// if it matches walk that chain and check if it exists in that chain
/// if it doesnt match you hash the reduced hash and repeat the process until you find it or you have looped through the number of loops
/// Because the reduction function uses an offset you have to loop through each chain with each offset to ensure you can crack the hash so after the inner loop executes the offset is incremented by the current round to check all possible offsets for the reduction
pub fn hash_crack(
    hash_to_crack: Vec<u8>,
    rainbow_table: Arc<Vec<(String, String)>>,
    algorithm: HashAlgo,
    num_links: usize,
    password_length: NonZeroUsize,
) -> Result<String> {
    let mut found = false;
    for round in 0..num_links {
        let mut current_hash = hash_to_crack.clone();
        let mut final_password = String::new();
        for link_number in 0..num_links {
            //this is the plain_text of hash need to check over and over again
            let offset = (link_number + round).try_into()
                .map_err(|e| anyhow!("Could not convert link_number + round to a usize - might have something to do with NonZeroUsize- {:?}", e))?;
            //println!("link number + round = {offset}");
            let reduced_text =
                reduction_function(&current_hash, offset, password_length, algorithm.clone())?;
            // println!("current password in chain: {reduced_text}");
            //let mut hash = Vec::new();

            //check if current reduced password matches the end of any of the chains
            //if it does walk that chain starting from the beginning for the hash
            for (start, end) in rainbow_table.iter() {
                //println!("start = {start}, end = {end}");

                if reduced_text == *end {
                    let mut current_plaintext = start.clone();
                    for link in 0..num_links {
                        let hash = hash_password(algorithm.clone(), &current_plaintext)?;
                        if hash == hash_to_crack {
                            final_password = current_plaintext;
                            info!("hash cracked pass = {final_password}");
                            found = true;
                            break;
                        } else {
                            let link_u128 = link.try_into().map_err(|e| anyhow!("Error converting link to u128 - might be NonZeroUsize issue - {:?}", e))?;
                            current_plaintext = reduction_function(
                                &hash,
                                link_u128,
                                password_length,
                                algorithm.clone(),
                            )?;
                        }
                    }
                }
                if found {
                    let cracked_hash = hex::encode(&hash_to_crack);
                    //println!("Password found: {}\t{}", cracked_hash, final_password);
                    let results = format!("{}\t{}\n", cracked_hash, final_password);
                    return Ok(results);
                }
            }
            if found {
                break;
            }
            current_hash = hash_password(algorithm.clone(), &reduced_text)?;
        }
        if found {
            break;
        }
    }
    if !found {
        // Send a specific message if no password is found
        let results = format!("{}\tPassword not found\n", hex::encode(&hash_to_crack));
        Ok(results)
    } else {
        panic!("should not be in this block means that it found the password but never returned it")
    }
}

pub enum Frame {
    Hash(String),
    HashPath(String),
    Misc(String),
}

pub fn hex_to_bytes(hex_string: &str) -> Option<Vec<u8>> {
    // Check if the string length is even
    //println!("len is: {}", hex_string.len());
    if hex_string.len() % 2 != 0 {
        //println!("odd hex");
        return None; // Invalid hex string
    }

    let mut bytes = Vec::new();

    // Iterate over pairs of characters in the hex string
    for i in (0..hex_string.len()).step_by(2) {
        let hex_pair = &hex_string[i..i + 2];
        // Parse the hexadecimal pair into a u8
        if let Ok(byte) = u8::from_str_radix(hex_pair, 16) {
            bytes.push(byte);
        } else {
            return None; // Invalid hex string
        }
    }

    Some(bytes)
}
