[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-24ddc0f5d75046c5622901739e7c5dd533143b0c8e959d652212380cedb1ea36.svg)](https://classroom.github.com/a/B4CBWnvw)
# Hashassin


### Demo
#### gen-hashes 
**cargo run -- gen-hashes** \
**--in-path** <password_file> \
**--out-path**<output_file> \
**--threads** <number_of_threads> \
**--algorithm** <hashing_algorithm> 
### algorithms:
    argon2<default>
    ascon
    sha3-512
    sha3-256
    sha512
    sha256
    md5 
    
## Testing the rainbowtable
    cargo run -- gen-passwords --out-path 100-passwords.txt --min-chars 5 --max-chars 5 --num-to-gen 100
    cargo run -- gen-hashes --in-path tests/100-passwords.txt --out-path tests/100-md5-hashes.txt
    cargo run -- gen-rainbow-table --in-path tests/100-passwords.txt --out-path tests/md5-5-rainbow-table.txt 
    cargo run -- crack --in-path tests/100-md5-hashes.txt --rainbow-table tests/md5-5-rainbow-table.txt


## Logging instructions
    RUST_LOG=info cargo run ...

