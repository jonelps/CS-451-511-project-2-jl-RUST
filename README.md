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

#### server
**cargo run -- server** \
**--host** <ip_address> **defaults to 127.0.0.1**\
**--port** <port_number> **defaults to 4515**\
**--threads** <number_of_threads> **defaults to 1**\
**--password-length** <password_length> **defaults to 4**\
**--num-links** <number_of_links> **defaults to 5**\
**--algorithm** <hashing_algorithm> **defaults to md5** \
**Supported Algorithms:** md5, sha256 

NOTE THAT THE SERVER FUNCTIONS AS FOLLOWS:
Client provides a hash or path to a hash file and offloads cracking responsibilities to server, server returns results to client.
    
    1. User runs the server with a dedicated rainbow table
    
    2. Client connects to server
    
    3. Client will input "CRACK *hash*" or "CRACK_PATH *hash*", anything else will prompt a message telling the user what the accepted formats are. Invalid paths will not work and result in an error.
    
    4. Server will read the hash/path, then take the appropriate action. For hash, it will try to crack it with the dedicated rainbow table. For a path to hash file it will take the input, convert it to a PathBuf, and then read from the file and call the crack function on the hashes using the dedicated rainbow table.
    
    5. Server will then return the output to the client terminal

    
## Testing the Rainbow Tables
### Generate Random passwords
    $ cargo run -- gen-passwords --out-path 100-passwords.txt --min-chars 5 --max-chars 5 --num-to-gen 100


### MD5 - With Intermediate Passwords of size 6
    $ cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 5
    $ cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5.table  --out-path tests/cracked.passwords --password-length 6 --threads 50

**Running this will generate MD5 hashes from the starting password and all intermediate passwords up to and not including the final password in the chain.** 

**Use --threads <#ofthreads> to add threading to any of the commands**

### SHA-256
    $ cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5.table --password-length 6 --test-file tests/intermediate-6.hashes --algorithm sha256 --threads 10
    $ cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5.table --password-length 6 --test-file tests/intermediate-6.hashes --algorithm sha256 --threads 25
**Running this will generate SHA256 hashes from the starting password and all intermediate passwords up to and not including the final password in the chain.** 

**Use --threads <#ofthreads> to add threading to any of the commands**

## Performance Report

### <u>MD5</u>

### --gen-rainbow-tables
**Benchmark tests the performance of --gen-rainbow-tables using 1,5,10,25,50 and 100 threads using hyperfine from blessed.rs**

    $ hyperfine -L threads 1,5,10,25,50,100 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-{threads}.table --password-length 6 --test-file tests/intermediate-6.hashes --threads {threads}'

    Benchmark 1: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-1.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 1
    Time (mean ± σ):     210.6 ms ±   6.9 ms    [User: 188.3 ms, System: 88.6 ms]
    Range (min … max):   201.9 ms … 229.8 ms    14 runs
    
    Benchmark 2: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-5.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 5
    Time (mean ± σ):     158.7 ms ±   4.8 ms    [User: 175.4 ms, System: 79.4 ms]
    Range (min … max):   149.8 ms … 171.3 ms    19 runs
    
    Benchmark 3: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-10.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 10
    Time (mean ± σ):     167.8 ms ±  26.5 ms    [User: 201.2 ms, System: 81.4 ms]
    Range (min … max):   151.2 ms … 259.5 ms    18 runs
    
    Warning: Statistical outliers were detected. Consider re-running this benchmark on a quiet PC without any interferences from other programs. It might help to use the '--warmup' or '--prepare' options.
    
    Benchmark 4: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-25.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 25
    Time (mean ± σ):     161.1 ms ±   7.1 ms    [User: 202.8 ms, System: 79.3 ms]
    Range (min … max):   152.9 ms … 177.7 ms    18 runs
    
    Benchmark 5: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-50.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 50
    Time (mean ± σ):     164.4 ms ±   5.1 ms    [User: 220.4 ms, System: 87.8 ms]
    Range (min … max):   153.8 ms … 172.1 ms    18 runs
    
    Benchmark 6: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-100.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 100
    Time (mean ± σ):     173.4 ms ±   6.1 ms    [User: 237.2 ms, System: 116.9 ms]
    Range (min … max):   162.8 ms … 189.0 ms    16 runs
    
    Summary
    'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-5.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 5' ran
        1.02 ± 0.05 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-25.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 25'
        1.04 ± 0.04 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-50.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 50'
        1.06 ± 0.17 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-10.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 10'
        1.09 ± 0.05 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-100.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 100'
        1.33 ± 0.06 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-1.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 1'

**This shows that the optimal number of threads from the given set 1,5,10,25,50 and 100 is 5 threads**


### --crack 
**Benchmark tests the performance of --crack using 1,5,10,25,50 and 100 threads using hyperfine from blessed.rs**
    $ hyperfine -L threads 1,5,10,25,50,100 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-{threads}
    .table --out-path tests/cracked-{threads}.passwords --password-length 6 --threads {threads}'

    Benchmark 1: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-1.table --out-path tests/cracked-1.passwords --password-length 6 --threads 1
    Time (mean ± σ):      2.591 s ±  0.082 s    [User: 2.595 s, System: 0.148 s]
    Range (min … max):    2.514 s …  2.799 s    10 runs
    
    Benchmark 2: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-5.table --out-path tests/cracked-5.passwords --password-length 6 --threads 5
    Time (mean ± σ):     701.1 ms ±  14.7 ms    [User: 2989.7 ms, System: 84.3 ms]
    Range (min … max):   679.1 ms … 735.2 ms    10 runs
    
    Benchmark 3: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-10.table --out-path tests/cracked-10.passwords --password-length 6 --threads 10
    Time (mean ± σ):     471.4 ms ±   7.4 ms    [User: 3555.2 ms, System: 88.2 ms]
    Range (min … max):   461.8 ms … 484.3 ms    10 runs
    
    Benchmark 4: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-25.table --out-path tests/cracked-25.passwords --password-length 6 --threads 25
    Time (mean ± σ):     448.6 ms ±  14.9 ms    [User: 4516.1 ms, System: 72.2 ms]
    Range (min … max):   432.5 ms … 486.4 ms    10 runs
    
    Benchmark 5: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-50.table --out-path tests/cracked-50.passwords --password-length 6 --threads 50
    Time (mean ± σ):     440.5 ms ±   7.3 ms    [User: 4545.5 ms, System: 68.3 ms]
    Range (min … max):   427.6 ms … 452.2 ms    10 runs
    
    Benchmark 6: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-100.table --out-path tests/cracked-100.passwords --password-length 6 --threads 100
    Time (mean ± σ):     453.4 ms ±  12.3 ms    [User: 4579.8 ms, System: 99.5 ms]
    Range (min … max):   434.5 ms … 476.6 ms    10 runs
    
    Summary
    'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-50.table --out-path tests/cracked-50.passwords --password-length 6 --threads 50' ran
        1.02 ± 0.04 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-25.table --out-path tests/cracked-25.passwords --password-length 6 --threads 25'
        1.03 ± 0.03 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-100.table --out-path tests/cracked-100.passwords --password-length 6 --threads 100'
        1.07 ± 0.02 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-10.table --out-path tests/cracked-10.passwords --password-length 6 --threads 10'
        1.59 ± 0.04 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-5.table --out-path tests/cracked-5.passwords --password-length 6 --threads 5'
        5.88 ± 0.21 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-1.table --out-path tests/cracked-1.passwords --password-length 6 --threads 1'

**This shows that the optimal number of threads from the given set 1,5,10,25,50 and 100 is 50 threads**

### <u>SHA256</u>

### --gen-rainbow-tables 
**Benchmark tests the performance of --gen-rainbow-tables using 1,5,10,25,50 and 100 threads using hyperfine from blessed.rs**

    $ hyperfine -L threads 1,5,10,25,50,100 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-{threads}.table --password-length 6 --test-file tests/intermediate-6.hashes --threads {threads} --algorithm sha256'

    Benchmark 1: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-1.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 1 --algorithm sha256
    Time (mean ± σ):     244.4 ms ±  18.2 ms    [User: 216.7 ms, System: 101.6 ms]
    Range (min … max):   231.0 ms … 293.8 ms    10 runs
    
    Benchmark 2: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-5.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 5 --algorithm sha256
    Time (mean ± σ):     166.8 ms ±  11.0 ms    [User: 225.3 ms, System: 83.5 ms]
    Range (min … max):   150.7 ms … 194.8 ms    18 runs
    
    Benchmark 3: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-10.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 10 --algorithm sha256
    Time (mean ± σ):     157.9 ms ±   5.8 ms    [User: 236.5 ms, System: 77.2 ms]
    Range (min … max):   147.8 ms … 168.6 ms    18 runs
    
    Benchmark 4: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-25.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 25 --algorithm sha256
    Time (mean ± σ):     183.3 ms ±  13.5 ms    [User: 263.2 ms, System: 89.4 ms]
    Range (min … max):   158.8 ms … 207.0 ms    16 runs
    
    Benchmark 5: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-50.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 50 --algorithm sha256
    Time (mean ± σ):     183.8 ms ±  12.3 ms    [User: 272.5 ms, System: 101.0 ms]
    Range (min … max):   168.6 ms … 205.1 ms    15 runs
    
    Benchmark 6: cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-100.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 100 --algorithm sha256
    Time (mean ± σ):     196.2 ms ±   9.7 ms    [User: 302.5 ms, System: 128.8 ms]
    Range (min … max):   180.4 ms … 219.6 ms    15 runs
    
    Summary
    'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-10.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 10 --algorithm sha256' ran
        1.06 ± 0.08 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-5.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 5 --algorithm sha256'
        1.16 ± 0.10 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-25.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 25 --algorithm sha256'
        1.16 ± 0.09 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-50.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 50 --algorithm sha256'
        1.24 ± 0.08 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-100.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 100 --algorithm sha256'
        1.55 ± 0.13 times faster than 'cargo run -- gen-rainbow-table --in-path md5-6/1k-6-char.passwords --out-path tests/rainbow-table-md5-1.table --password-length 6 --test-file tests/intermediate-6.hashes --threads 1 --algorithm sha256'

**This shows that the optimal number of threads from the given set 1,5,10,25,50 and 100 is 10 threads**

### --crack
**Benchmark tests the performance of --crack using 1,5,10,25,50 and 100 threads using hyperfine from blessed.rs**

    $ hyperfine -L threads 1,5,10,25,50,100 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-{threads}.table --out-path tests/cracked-{threads}.passwords --password-length 6 --threads {threads} --algorithm sha256'

    Benchmark 1: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-1.table --out-path tests/cracked-1.passwords --password-length 6 --threads 1 --algorithm sha256
    Time (mean ± σ):      2.924 s ±  0.102 s    [User: 2.947 s, System: 0.158 s]
    Range (min … max):    2.756 s …  3.074 s    10 runs
    
    Benchmark 2: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-5.table --out-path tests/cracked-5.passwords --password-length 6 --threads 5 --algorithm sha256
    Time (mean ± σ):     801.1 ms ±  43.3 ms    [User: 3464.9 ms, System: 92.2 ms]
    Range (min … max):   751.8 ms … 894.7 ms    10 runs
    
    Benchmark 3: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-10.table --out-path tests/cracked-10.passwords --password-length 6 --threads 10 --algorithm sha256
    Time (mean ± σ):     538.1 ms ±  19.7 ms    [User: 4099.4 ms, System: 91.7 ms]
    Range (min … max):   521.9 ms … 584.0 ms    10 runs
    
    Benchmark 4: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-25.table --out-path tests/cracked-25.passwords --password-length 6 --threads 25 --algorithm sha256
    Time (mean ± σ):     482.5 ms ±  11.5 ms    [User: 4967.7 ms, System: 76.3 ms]
    Range (min … max):   472.7 ms … 510.5 ms    10 runs
    
    Benchmark 5: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-50.table --out-path tests/cracked-50.passwords --password-length 6 --threads 50 --algorithm sha256
    Time (mean ± σ):     485.2 ms ±   7.1 ms    [User: 4977.7 ms, System: 87.4 ms]
    Range (min … max):   475.3 ms … 493.7 ms    10 runs
    
    Benchmark 6: cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-100.table --out-path tests/cracked-100.passwords --password-length 6 --threads 100 --algorithm sha256
    Time (mean ± σ):     510.4 ms ±  25.5 ms    [User: 5048.4 ms, System: 114.9 ms]
    Range (min … max):   477.3 ms … 568.4 ms    10 runs
    
    Summary
    'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-25.table --out-path tests/cracked-25.passwords --password-length 6 --threads 25 --algorithm sha256' ran
        1.01 ± 0.03 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-50.table --out-path tests/cracked-50.passwords --password-length 6 --threads 50 --algorithm sha256'
        1.06 ± 0.06 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-100.table --out-path tests/cracked-100.passwords --password-length 6 --threads 100 --algorithm sha256'
        1.12 ± 0.05 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-10.table --out-path tests/cracked-10.passwords --password-length 6 --threads 10 --algorithm sha256'
        1.66 ± 0.10 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-5.table --out-path tests/cracked-5.passwords --password-length 6 --threads 5 --algorithm sha256'
        6.06 ± 0.26 times faster than 'cargo run -- crack --in-path tests/intermediate-6.hashes --rainbow-table tests/rainbow-table-md5-1.table --out-path tests/cracked-1.passwords --password-length 6 --threads 1 --algorithm sha256'

**This shows that the optimal number of threads from the given set 1,5,10,25,50 and 100 is 25 threads**


### Logging Instructions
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
    tokio = { version = "1", features=["full"] }
    tokio-util = { version = "0.7.10", features = ["full"] }
    tokio-stream = { version = "0.1.15", features = ["full"] }
    bytes = "1.6.0"
    futures = "0.3"
