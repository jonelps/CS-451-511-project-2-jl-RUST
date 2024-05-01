[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-24ddc0f5d75046c5622901739e7c5dd533143b0c8e959d652212380cedb1ea36.svg)](https://classroom.github.com/a/B4CBWnvw)
# Hashassin


## Instructions
#### gen-hashes 
**cargo run -- gen-hashes** \
**--in-path** <password_file> \
**--out-path**<output_file> **defaults to stdout**\
**--threads** <number_of_threads> **defaults to 1**\
**--algorithm** <hashing_algorithm> **defaults to md5**\
**Supported Algorithms:** argon2, ascon, sha3-512, sha3-256, sha512, sha256, md5 

#### gen-rainbow-table 
**cargo run -- gen-rainbow-table** \
**--in-path** <password_file> \
**--out-path**<output_file> **defaults to stdout**\
**--threads** <number_of_threads> **defaults to 1**\
**--password-length** <password_length> **defaults to 4**\
**--num-links** <number_of_links> **defaults to 5**\
**--algorithm** <hashing_algorithm> **defaults to md5** \
**Supported Algorithms:** md5, sha256 

#### crack
**cargo run -- crack** \
**--in-path** <hashes_to_crack> \
**--rainbow-table** <rainbow_table> \
**--out-path**<output_file> **defaults to stdout**\
**--threads** <number_of_threads> **defaults to 1**\
**--password-length** <password_length> **defaults to 4**\
**--num-links** <number_of_links> **defaults to 5**\
**--algorithm** <hashing_algorithm> **defaults to md5** \
**Supported Algorithms:** md5, sha256 

    
## Testing the rainbowtables
### MD5
    $ cargo run -- gen-passwords --out-path 100-passwords.txt --min-chars 5 --max-chars 5 --num-to-gen 100
    $ cargo run -- gen-hashes --in-path tests/100-passwords.txt --out-path tests/100-md5-hashes.txt
    $ cargo run -- gen-rainbow-table --in-path tests/100-passwords.txt --out-path tests/md5-5-rainbow-table.txt 
    $ cargo run -- crack --in-path tests/100-md5-hashes.txt --rainbow-table tests/md5-5-rainbow-table.txt

### SHA-256
    $ cargo run -- gen-hashes --in-path tests/seeds.txt --out-path tests/sha-256-hashes.txt --algorithm sha256
    $ cargo run -- gen-rainbow-table --in-path tests/passwords.txt --out-path tests/sha256-rainbowtable.txt --algorithm sha256
    $ cargo run -- crack --in-path tests/sha-256-hashes.txt --rainbow-table tests/sha256-rainbowtable.txt --algorithm sha256 --threads 20 --out-path tests/cracked-sha256.txt




### Logging instructions
    RUST_LOG=info cargo run ...


### Crates Used
    anyhow = "1.0.79"
    hex = "0.4.3"
    md-5 = "0.10.6"
    sha2 = "0.10.8"
    sha3 = "0.10.8"
    argon2 = "0.5.3"
    ascon-hash = "0.2.0"
    clap = { version = "4.5.1", features = ["env", "derive", "wrap_help"] }
    rand = "0.8"
    tracing = "0.1.40"
    tracing-subscriber = "0.3.18"
    dotenvy = "0.15.7"
    crossbeam-channel = "0.5.12"